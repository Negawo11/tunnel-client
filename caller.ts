import { chatPollResult, chatReceipt, chatReply, type ChatResult } from './chat.js'
import http from 'node:http'
import { resolve4 } from 'node:dns/promises'
import { BlockList, isIPv4 } from 'node:net'
import https from 'node:https'
import { randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import type { Socket } from 'node:net'
import { type Access, accessFor, begin, finish, open, seal, type SessionKeys } from './session.js'
import {
  completed, pollSeconds, responseFrame, snapshotSchema, streamEvent, taskResult, working,
  type Request, type Snapshot, type StreamEvent
} from './protocol.js'
import {
  type CallerConfig, type DirectoryRecord, type Identity, chatScope, identity, now, requireValid, validateRecord
} from './auth.js'

// A directory record can point at an untrusted DNS zone. Connect only to a
// vetted address, retaining the hostname for SNI and certificate verification.
const blocked = new BlockList()
for (const cidr of [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.31.196.0/24', '192.52.193.0/24',
  '192.88.99.0/24', '192.168.0.0/16', '192.175.48.0/24', '198.18.0.0/15', '198.51.100.0/24',
  '203.0.113.0/24', '224.0.0.0/3', '168.63.129.16/32'
]) {
  const [address, bits] = cidr.split('/')
  blocked.addSubnet(address!, Number(bits))
}
export function publicAddress(ip: string) {
  return isIPv4(ip) && !blocked.check(ip)
}

async function peerAgent(origin: string, local?: boolean) {
  const options = { keepAlive: true, maxSockets: 1 }
  if (local) return new http.Agent(options)
  const address = (await resolve4(new URL(origin).hostname)).find(publicAddress)
  requireValid(address)
  return new https.Agent({
    ...options, family: 4,
    lookup: (_host, _options, done) => done(null, address, 4)
  })
}

function post(
  transport: typeof http | typeof https,
  agent: http.Agent,
  url: string,
  headers: Record<string, string>,
  body: string,
  signal: AbortSignal,
  expectedSocket?: Socket
) {
  return new Promise<http.IncomingMessage>((resolve, reject) => {
    const request = transport.request(url, {
      method: 'POST', agent, signal,
      headers: { ...headers, 'Content-Length': Buffer.byteLength(body) }
    }, response => {
      if (response.statusCode !== 200) {
        response.destroy()
        reject(new Error('Peer HTTP ' + response.statusCode))
      } else resolve(response)
    })
    request.once('error', reject)
    request.once('socket', socket => {
      if (expectedSocket && socket !== expectedSocket) {
        request.destroy(new Error('Peer connection changed'))
        return
      }
      request.end(body)
    })
  })
}

async function readSmall(response: http.IncomingMessage) {
  let raw = ''
  for await (const chunk of response.setEncoding('utf8')) {
    raw += chunk
    requireValid(raw.length <= 73728)
  }
  return raw
}

export function requestFor(taskId?: string | null): Request {
  const rpc = { jsonrpc: '2.0', id: randomUUID() } as const
  if (taskId) return { ...rpc, method: 'GetTask', params: { id: taskId } }
  return {
    ...rpc, method: 'SendStreamingMessage',
    params: { message: { role: 'ROLE_USER', messageId: randomUUID(), parts: [{ text: 'inventory' }] } }
  }
}

export function deliveryFor(origin: string, mode: CallerConfig['delivery'] = 'auto') {
  if (mode !== 'auto') return mode
  return new URL(origin).hostname.endsWith('.trycloudflare.com') ? 'poll' : 'sse'
}

interface Conversation {
  self: Identity
  target: ReturnType<typeof validateRecord>
  access: Access
  transport: typeof http | typeof https
  agent: http.Agent
  deadline: AbortSignal
}

type ChatRequest = { jsonrpc: '2.0', id: string } & (
  | { method: 'ChatPoll', params: Record<string, never> }
  | { method: 'ChatReply', params: { id: string, text: string } }
)

// Both protocols use the same socket checks, fresh keys and authenticated frame IDs.
function exchange(c: Conversation, rpc: ChatRequest): AsyncGenerator<never, ChatResult>
function exchange(c: Conversation, rpc: Request, wait?: boolean): AsyncGenerator<StreamEvent, Snapshot | undefined>
async function* exchange(
  conversation: Conversation, rpc: Request | ChatRequest, wait = false
): AsyncGenerator<StreamEvent, Snapshot | ChatResult | undefined> {
  const { self, target, access, transport, agent, deadline } = conversation
  const expires = access.exp * 1000
  requireValid(Date.now() < expires, 'Access expired')
  const handshake = await begin(self, access)
  let keys: SessionKeys | undefined
  try {
    const hello = await post(transport, agent, access.origin + '/peer', {
      'Content-Type': 'application/json'
    }, handshake.body, AbortSignal.any([deadline, AbortSignal.timeout(5000)]))
    const socket = hello.socket
    const session = await finish(handshake, target, await readSmall(hello))
    handshake.secretKey.fill(0)
    keys = session.keys
    requireValid(socket && Date.now() < expires)
    const body = await seal(keys.request, 0, rpc)
    const response = await post(transport, agent, access.origin + '/rpc', {
      'X-Session': session.sessionId, 'A2A-Version': '1.0',
      'Content-Type': 'application/jose',
      Accept: rpc.method === 'SendStreamingMessage' ? 'text/event-stream, application/jose' : 'application/jose',
      ...(wait && { Prefer: 'wait=' + pollSeconds })
    }, body, deadline, socket)
    let sequence = 0
    async function verified(compact: string): Promise<unknown> {
      const frame = responseFrame.parse(await open(session.keys.response, sequence++, compact))
      requireValid(Date.now() < expires, 'Access expired')
      requireValid(frame.id === rpc.id)
      if (frame.error) throw new Error('RPC error ' + frame.error.code)
      return frame.result
    }

    if (response.headers['content-type'] === 'application/jose') {
      const value = await verified(await readSmall(response))
      if (rpc.method === 'ChatReply') return chatReceipt.parse(value)
      if (rpc.method === 'ChatPoll') {
        const result = chatPollResult.parse(value)
        requireValid(!result.message || (result.message.expires > now() && result.message.expires <= now() + 330))
        return result
      }
      if (rpc.method === 'SendMessage') return taskResult.parse(value).task
      const result = snapshotSchema.parse(value)
      requireValid(rpc.method === 'GetTask' && result.id === rpc.params.id)
      return result
    }
    requireValid(response.headers['content-type'] === 'text/event-stream' && rpc.method === 'SendStreamingMessage')
    let pending = ''
    let task: Snapshot | undefined
    for await (const chunk of response.setEncoding('utf8')) {
      pending += chunk
      requireValid(pending.length <= 32768)
      while (pending.includes('\n\n')) {
        const end = pending.indexOf('\n\n')
        const match = /^data: (.+)$/.exec(pending.slice(0, end))
        pending = pending.slice(end + 2)
        requireValid(match?.[1])
        const event = streamEvent.parse(await verified(match[1]))
        if (!task) {
          requireValid('task' in event && event.task.status.state === working)
          task = event.task
        } else {
          requireValid(!('task' in event))
          const update = 'artifactUpdate' in event ? event.artifactUpdate : event.statusUpdate
          requireValid(update.taskId === task.id && update.contextId === task.contextId)
        }
        yield event
        if ('statusUpdate' in event && event.statusUpdate.status.state === completed) return
      }
    }
    throw new Error('Stream interrupted before completion')
  } finally {
    handshake.secretKey.fill(0)
    keys?.destroy()
  }
}

async function* followTask(conversation: Conversation, task: Snapshot): AsyncGenerator<StreamEvent> {
  const { deadline, access } = conversation
  const expires = access.exp * 1000
  requireValid(task.status.state === working)
  yield { task }
  let retried = false
  while (Date.now() < expires) {
    const started = Date.now()
    let snapshot: Snapshot | undefined
    try {
      snapshot = yield* exchange(conversation, requestFor(task.id), true)
    } catch (error) {
      // Only retry a read after a transient disconnect. Never resubmit SendMessage.
      const code = (error as NodeJS.ErrnoException)?.code
      if (retried || !code || !['ECONNRESET', 'EPIPE', 'ETIMEDOUT'].includes(code)) throw error
      retried = true
      await delay(250, undefined, { signal: deadline })
      continue
    }
    requireValid(snapshot && snapshot.id === task.id && snapshot.contextId === task.contextId)
    if (snapshot.status.state === working) {
      // A proxy may strip Prefer. Bound the rate even when the peer responds immediately.
      const pause = started + 1000 - Date.now()
      if (pause > 0) await delay(pause, undefined, { signal: deadline })
      continue
    }
    const ref = { taskId: task.id, contextId: task.contextId }
    for (const artifact of snapshot.artifacts) {
      requireValid(Date.now() < expires, 'Access expired')
      yield { artifactUpdate: { ...ref, artifact, lastChunk: true } }
    }
    requireValid(Date.now() < expires, 'Access expired')
    yield { statusUpdate: { ...ref, status: snapshot.status } }
    return
  }
  throw new Error('Access expired')
}

async function connect(config: CallerConfig, record: DirectoryRecord): Promise<Conversation> {
  const self = identity(config)
  const target = validateRecord(record, config.recipient, config.local)
  const access = accessFor(self, config, record)
  const transport = config.local === true ? http : https
  const agent = await peerAgent(access.origin, config.local)
  const deadline = AbortSignal.timeout(Math.max(1, access.exp * 1000 - Date.now() + 250))
  return { self, target, access, transport, agent, deadline }
}

export async function chatExchange(config: CallerConfig, record: DirectoryRecord, answer?: unknown) {
  const common = { jsonrpc: '2.0', id: randomUUID() } as const
  const rpc: ChatRequest = answer === undefined
    ? { ...common, method: 'ChatPoll', params: {} }
    : { ...common, method: 'ChatReply', params: chatReply.parse(answer) }
  const conversation = await connect(config, record)
  conversation.access.scope = chatScope
  try {
    const result = await exchange(conversation, rpc).next()
    requireValid(result.done)
    return result.value
  } finally {
    conversation.agent.destroy()
  }
}

export async function* call(
  config: CallerConfig, record: DirectoryRecord, rpc: Request = requestFor()
): AsyncGenerator<StreamEvent | Snapshot> {
  const conversation = await connect(config, record)
  try {
    // Choose before submitting. A failed stream may already have created a task.
    if (rpc.method === 'SendStreamingMessage' && deliveryFor(record.origin, config.delivery) === 'poll') {
      rpc = { ...rpc, method: 'SendMessage', params: { ...rpc.params, configuration: { returnImmediately: true } } }
    }
    const task = yield* exchange(conversation, rpc)
    if (task && rpc.method === 'SendMessage') yield* followTask(conversation, task)
    else if (task) yield task
  } finally {
    conversation.agent.destroy()
  }
}

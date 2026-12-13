import http from 'node:http'
import https from 'node:https'
import { randomUUID } from 'node:crypto'
import type { Socket } from 'node:net'
import { begin, finish, open, seal, type SessionKeys } from './session.js'
import {
  completed, responseFrame, snapshotSchema, streamEvent, working,
  type Request, type Snapshot, type StreamEvent
} from './protocol.js'
import { type CallerConfig, checkOrigin, identity, requireValid, verifyGrant } from './auth.js'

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

export async function* call(
  config: CallerConfig, token: string, rpc: Request = requestFor()
): AsyncGenerator<StreamEvent | Snapshot> {
  const self = identity(config)
  const grant = await verifyGrant(token, self, config.recipient)
  requireValid(grant.sender === self.id && grant.senderKey === self.pin &&
    grant.senderSlhKey === self.slhPin && grant.sub === config.user)
  checkOrigin(grant.origin, config.local)
  const transport = config.local === true ? http : https
  const agent = new transport.Agent({ keepAlive: true, maxSockets: 1 })
  const expires = grant.exp * 1000
  const deadline = AbortSignal.timeout(Math.max(1, expires - Date.now() + 250))
  const handshake = await begin(self, token)
  let keys: SessionKeys | undefined
  try {
    const hello = await post(transport, agent, grant.origin + '/peer', {
      'Content-Type': 'application/json'
    }, handshake.body, AbortSignal.any([deadline, AbortSignal.timeout(5000)]))
    const socket = hello.socket
    const session = await finish(handshake, grant, await readSmall(hello))
    handshake.secretKey.fill(0)
    keys = session.keys
    requireValid(socket && Date.now() < expires)
    const body = await seal(keys.request, 0, rpc)
    const response = await post(transport, agent, grant.origin + '/rpc', {
      'X-Session': session.sessionId, 'A2A-Version': '1.0',
      'Content-Type': 'application/jose', Accept: 'text/event-stream, application/jose'
    }, body, deadline, socket)
    let sequence = 0
    async function verified(compact: string): Promise<unknown> {
      const frame = responseFrame.parse(await open(session.keys.response, sequence++, compact))
      requireValid(Date.now() < expires, 'Grant expired')
      requireValid(frame.id === rpc.id)
      if (frame.error) throw new Error('RPC error ' + frame.error.code)
      return frame.result
    }

    if (response.headers['content-type'] === 'application/jose') {
      const result = snapshotSchema.parse(await verified(await readSmall(response)))
      requireValid(rpc.method === 'GetTask' && result.id === rpc.params.id)
      yield result
      return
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
    agent.destroy()
  }
}

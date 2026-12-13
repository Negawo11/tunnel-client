import type { TextMailbox } from './chat.js'
import http from 'node:http'
import { randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import {
  completed, getParams, immediateParams, pollSeconds, request as rpcRequest, rpcId, sendParams, working,
  type RpcReply, type Snapshot, type StreamEvent
} from './protocol.js'
import { type ReceiverConfig, chatScope, checkOrigin, identity, requireValid, validNonce } from './auth.js'
import { type Access, accept, authenticate, authorized, open, seal, type SessionKeys } from './session.js'

const duration = 2600
interface StoredTask {
  id: string
  contextId: string
  owner: string
  ready: number
  artifact: Snapshot['artifacts'][number]
}

interface PendingSession {
  access: Access
  keys: SessionKeys
  until: number
  timer: NodeJS.Timeout
}

async function readBody(request: http.IncomingMessage) {
  const parts: Buffer[] = []
  let size = 0
  for await (const chunk of request) {
    requireValid(Buffer.isBuffer(chunk))
    size += chunk.length
    requireValid(size <= (request.url === '/peer' ? 80 * 1024 : 16384))
    parts.push(chunk)
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts))
}

function snapshot(task: StoredTask): Snapshot {
  const done = Date.now() >= task.ready
  return {
    id: task.id, contextId: task.contextId,
    status: { state: done ? completed : working },
    artifacts: done ? [task.artifact] : []
  }
}

async function serveRpc(
  response: http.ServerResponse,
  access: Access,
  key: Buffer,
  input: unknown,
  tasks: Map<string, StoredTask>,
  version: unknown,
  prefer: http.IncomingHttpHeaders['prefer'],
  config: ReceiverConfig,
  chat?: TextMailbox
) {
  const expires = access.exp * 1000
  async function reply(rpc: RpcReply) {
    const compact = await seal(key, 0, rpc)
    requireValid(!response.destroyed && Date.now() < expires)
    response.writeHead(200, { 'Content-Type': 'application/jose' })
    response.end(compact)
  }

  const request = rpcRequest.safeParse(input)
  if (!request.success) {
    const parsedId = z.object({ id: rpcId }).safeParse(input)
    return reply({
      jsonrpc: '2.0', id: parsedId.data?.id ?? null,
      error: { code: -32600, message: 'Invalid request' }
    })
  }

  const { jsonrpc, id, method, params } = request.data
  const envelope = { jsonrpc, id }
  const error = (code: number, message: string) =>
    reply({ ...envelope, error: { code, message } })
  if (version !== '1.0') return error(-32009, 'Version not supported')

  if (access.scope === chatScope) {
    if (!chat) return error(-32601, 'Chat disabled')
    const allowed = () => chat.matches(access) && authorized(config, access)
    requireValid(allowed())
    if (method === 'ChatPoll' && z.strictObject({}).safeParse(params).success) {
      const stop = new AbortController()
      response.once('close', () => stop.abort())
      if (response.destroyed) return
      const message = await chat.poll(stop.signal, access.exp, allowed)
      requireValid(allowed())
      return reply({ ...envelope, result: { message } })
    }
    if (method === 'ChatReply' && chat.accept(params))
      return reply({ ...envelope, result: { accepted: true } })
    return error(-32602, 'Chat request rejected')
  }

  const owner = JSON.stringify([access.user, access.sender.id, access.recipient, access.scope])
  if (method === 'GetTask') {
    const lookup = getParams.safeParse(params)
    const task = lookup.success ? tasks.get(lookup.data.id) : undefined
    if (!task || task.owner !== owner) return error(-32001, 'Task not found')
    // Prefer affects timing only. A normal GetTask remains an immediate snapshot.
    const wait = Math.min(task.ready, expires, Date.now() + pollSeconds * 1000) - Date.now()
    if (prefer === 'wait=' + pollSeconds && wait > 0) {
      const stop = new AbortController()
      const cancel = () => stop.abort()
      response.once('close', cancel)
      try {
        if (response.destroyed) return
        await delay(wait, undefined, { signal: stop.signal })
      } finally {
        response.off('close', cancel)
      }
      if (tasks.get(task.id) !== task) return error(-32001, 'Task not found')
    }
    return reply({ ...envelope, result: snapshot(task) })
  }
  if (method !== 'SendStreamingMessage' && method !== 'SendMessage')
    return error(-32601, 'Method not found')
  const schema = method === 'SendMessage' ? immediateParams : sendParams
  if (!schema.safeParse(params).success) return error(-32602, 'Expected inventory request')

  if (tasks.size >= 512) return error(-32603, 'Busy')
  const task: StoredTask = {
    owner, id: randomUUID(), contextId: randomUUID(), ready: Date.now() + duration,
    artifact: { artifactId: randomUUID(), parts: [{ text: 'Synthetic inventory: 12 apples' }] }
  }
  tasks.set(task.id, task)
  setTimeout(() => tasks.delete(task.id), 60000).unref()
  if (method === 'SendMessage') return reply({ ...envelope, result: { task: snapshot(task) } })

  const stop = new AbortController()
  const timeout = setTimeout(() => response.end(), Math.max(0, expires - Date.now()))
  response.once('close', () => {
    clearTimeout(timeout)
    stop.abort()
  })
  response.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store, no-transform' })
  let sequence = 0
  async function emit(result: StreamEvent) {
    const compact = await seal(key, sequence++, { ...envelope, result })
    if (response.destroyed || response.writableEnded || Date.now() >= expires) {
      response.end()
      return false
    }
    response.write('data: ' + compact + '\n\n')
    return true
  }
  if (!await emit({ task: snapshot(task) })) return
  await delay(duration, undefined, { signal: stop.signal })
  const ref = { taskId: task.id, contextId: task.contextId }
  if (!await emit({ artifactUpdate: { ...ref, artifact: task.artifact, lastChunk: true } })) return
  await emit({ statusUpdate: { ...ref, status: { state: completed } } })
  response.end()
}

export function receiver(config: ReceiverConfig, chat?: TextMailbox) {
  checkOrigin(config.origin, config.local)
  const self = identity(config)
  const pending = new Map<string, PendingSession>()
  const seen = new Set<string>()
  const tasks = new Map<string, StoredTask>()
  async function handle(request: http.IncomingMessage, response: http.ServerResponse) {
    response.setHeader('Cache-Control', 'no-store')
    if (request.method !== 'POST' || !['/peer', '/rpc'].includes(request.url ?? ''))
      return response.writeHead(404).end()
    const raw = await readBody(request)
    if (request.url === '/peer') {
      requireValid(pending.size < 128 && seen.size < 1024)
      const hello = authenticate(self, config, raw)
      if (hello.access.scope === chatScope) requireValid(chat?.matches(hello.access))
      const expires = hello.access.exp * 1000
      requireValid(!seen.has(hello.clientNonce) && Date.now() < expires)
      seen.add(hello.clientNonce)
      setTimeout(() => seen.delete(hello.clientNonce), expires - Date.now()).unref()

      const { sessionId, body, keys } = await accept(self, hello)
      if (Date.now() >= expires) {
        keys.destroy()
        return response.writeHead(403).end()
      }
      const until = Math.min(expires, Date.now() + 5000)
      const timer = setTimeout(() => {
        keys.destroy()
        pending.delete(sessionId)
      }, until - Date.now()).unref()
      pending.set(sessionId, { access: hello.access, keys, until, timer })
      response.setHeader('Content-Type', 'application/json')
      return response.end(body)
    }

    const sessionId = request.headers['x-session']
    requireValid(validNonce(sessionId) && request.headers['content-type'] === 'application/jose')
    const session = pending.get(sessionId)
    requireValid(session && Date.now() < session.until)
    // Consume before the first await so concurrent replays cannot both win.
    pending.delete(sessionId)
    clearTimeout(session.timer)
    try {
      const input = await open(session.keys.request, 0, raw)
      requireValid(Date.now() < session.until)
      await serveRpc(response, session.access, session.keys.response, input, tasks,
        request.headers['a2a-version'], request.headers.prefer, config, chat)
    } finally {
      session.keys.destroy()
    }
  }

  const server = http.createServer({ requestTimeout: 10000, headersTimeout: 5000 }, (request, response) => {
    handle(request, response).catch(() => {
      if (response.headersSent) response.destroy()
      else response.writeHead(403).end()
    })
  })
  server.maxConnections = 128
  return server
}

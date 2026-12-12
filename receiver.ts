import http from 'node:http'
import { randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import {
  completed, getParams, request as rpcRequest, rpcId, sendParams, working,
  type RpcReply, type Snapshot, type StreamEvent
} from './protocol.js'
import { type AgentConfig, type Grant, type Identity, identity, nonce, proof, requireValid, validNonce, verifyGrant, verifyProof } from './auth.js'

const duration = 2600
interface StoredTask {
  id: string
  contextId: string
  owner: string
  ready: number
  artifact: Snapshot['artifacts'][number]
}

interface Challenge {
  token: string
  clientNonce: string
  until: number
}

const controlRequest = z.object({ nonce: z.string() })

async function readBody(request: http.IncomingMessage) {
  const parts: Buffer[] = []
  let size = 0
  for await (const chunk of request) {
    requireValid(Buffer.isBuffer(chunk))
    size += chunk.length
    requireValid(size <= 8192)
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

function rpcResponse(response: http.ServerResponse, self: Identity, signature: string, rpc: RpcReply) {
  const raw = JSON.stringify(rpc)
  response.writeHead(200, {
    'Content-Type': 'application/json',
    'X-Proof': proof(self.key, 'response', signature, 0, raw)
  })
  response.end(raw)
}

async function serveRpc(
  response: http.ServerResponse,
  self: Identity,
  grant: Grant,
  signature: string,
  input: unknown,
  tasks: Map<string, StoredTask>,
  version: unknown
) {
  const request = rpcRequest.safeParse(input)
  if (!request.success) {
    const parsedId = z.object({ id: rpcId }).safeParse(input)
    return rpcResponse(response, self, signature, {
      jsonrpc: '2.0', id: parsedId.data?.id ?? null,
      error: { code: -32600, message: 'Invalid request' }
    })
  }

  const { jsonrpc, id, method, params } = request.data
  const envelope = { jsonrpc, id }
  const error = (code: number, message: string) =>
    rpcResponse(response, self, signature, { ...envelope, error: { code, message } })
  if (version !== '1.0') return error(-32009, 'Version not supported')

  const owner = JSON.stringify([grant.sub, grant.sender, grant.senderKey, grant.aud, grant.scope])
  if (method === 'GetTask') {
    const lookup = getParams.safeParse(params)
    const task = lookup.success ? tasks.get(lookup.data.id) : undefined
    if (!task || task.owner !== owner) return error(-32001, 'Task not found')
    return rpcResponse(response, self, signature, { ...envelope, result: snapshot(task) })
  }
  if (method !== 'SendStreamingMessage') return error(-32601, 'Method not found')
  if (!sendParams.safeParse(params).success) return error(-32602, 'Expected inventory request')

  if (tasks.size >= 512) return error(-32603, 'Busy')
  const task: StoredTask = {
    owner, id: randomUUID(), contextId: randomUUID(), ready: Date.now() + duration,
    artifact: { artifactId: randomUUID(), parts: [{ text: 'Synthetic inventory: 12 apples' }] }
  }
  tasks.set(task.id, task)
  setTimeout(() => tasks.delete(task.id), 60000).unref()

  const stop = new AbortController()
  const expires = grant.exp * 1000
  const timeout = setTimeout(() => response.end(), Math.max(0, expires - Date.now()))
  response.once('close', () => {
    clearTimeout(timeout)
    stop.abort()
  })
  response.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store, no-transform' })
  let sequence = 0
  function emit(result: StreamEvent) {
    if (response.destroyed || response.writableEnded || Date.now() >= expires) {
      response.end()
      return false
    }
    const raw = JSON.stringify({ ...envelope, result })
    const signed = proof(self.key, 'response', signature, sequence++, raw)
    response.write(': proof ' + signed + '\ndata: ' + raw + '\n\n')
    return true
  }
  if (!emit({ task: snapshot(task) })) return
  await delay(duration, undefined, { signal: stop.signal })
  const ref = { taskId: task.id, contextId: task.contextId }
  if (!emit({ artifactUpdate: { ...ref, artifact: task.artifact, lastChunk: true } })) return
  emit({ statusUpdate: { ...ref, status: { state: completed } } })
  response.end()
}

export function receiver(config: AgentConfig) {
  const self = identity(config)
  const pending = new Map<string, Challenge>()
  const tasks = new Map<string, StoredTask>()
  async function handle(request: http.IncomingMessage, response: http.ServerResponse) {
    response.setHeader('Cache-Control', 'no-store')
    if (request.method !== 'POST' || !['/control', '/peer', '/rpc'].includes(request.url ?? ''))
      return response.writeHead(404).end()
    const raw = await readBody(request)
    if (request.url === '/control') {
      const { nonce: challenge } = controlRequest.parse(JSON.parse(raw))
      requireValid(validNonce(challenge))
      const signed = proof(self.key, 'register', self.id, self.origin, challenge)
      return response.end(Buffer.from(signed, 'base64url'))
    }

    const headers = request.headers
    requireValid(headers.authorization && headers.authorization.startsWith('Bearer '))
    const token = headers.authorization.slice(7)
    const grant = await verifyGrant(token, self, self.id)
    requireValid(grant.origin === self.origin && grant.recipientKey === self.pin)
    const signature = headers['x-proof']
    const clientNonce = headers['x-client-nonce']
    requireValid(validNonce(clientNonce))
    if (request.url === '/peer') {
      verifyProof(grant.caller, signature, 'hello', token, clientNonce)
      requireValid(pending.size < 512)
      const challenge = nonce()
      pending.set(challenge, { token, clientNonce, until: Date.now() + 5000 })
      setTimeout(() => pending.delete(challenge), 5000).unref()
      response.setHeader('Content-Type', 'application/json')
      return response.end(JSON.stringify({
        challenge, proof: proof(self.key, 'peer', token, clientNonce, challenge)
      }))
    }

    const challenge = headers['x-challenge']
    requireValid(validNonce(challenge))
    const session = pending.get(challenge)
    requireValid(session?.token === token && session.clientNonce === clientNonce && Date.now() < session.until)
    verifyProof(grant.caller, signature, 'POST /rpc', token, clientNonce, challenge, raw)
    pending.delete(challenge)
    requireValid(Date.now() < grant.exp * 1000)
    await serveRpc(response, self, grant, signature, JSON.parse(raw), tasks, headers['a2a-version'])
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

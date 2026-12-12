import http from 'node:http'
import https from 'node:https'
import { randomUUID } from 'node:crypto'
import type { Socket } from 'node:net'
import { z } from 'zod'
import {
  completed, responseFrame, snapshotSchema, streamEvent, working,
  type Request, type Snapshot, type StreamEvent
} from './protocol.js'
import { type CallerConfig, checkOrigin, identity, nonce, proof, requireValid, validNonce, verifyGrant, verifyProof } from './auth.js'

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
      headers: { ...headers, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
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
    requireValid(raw.length <= 16384)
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

const peerResponse = z.object({ challenge: z.string(), proof: z.string() })

export async function* call(
  config: CallerConfig, token: string, rpc: Request = requestFor()
): AsyncGenerator<StreamEvent | Snapshot> {
  const self = identity(config)
  const grant = await verifyGrant(token, self, config.recipient)
  requireValid(grant.sender === self.id && grant.senderKey === self.pin && grant.sub === config.user)
  checkOrigin(grant.origin, config.local)
  const transport = config.local === true ? http : https
  const agent = new transport.Agent({ keepAlive: true, maxSockets: 1 })
  const expires = grant.exp * 1000
  const deadline = AbortSignal.timeout(Math.max(1, expires - Date.now() + 250))
  const clientNonce = nonce()
  const headers = { Authorization: 'Bearer ' + token, 'X-Client-Nonce': clientNonce }

  try {
    const hello = await post(transport, agent, grant.origin + '/peer', {
      ...headers, 'X-Proof': proof(self.key, 'hello', token, clientNonce)
    }, '{}', AbortSignal.any([deadline, AbortSignal.timeout(5000)]))
    const socket = hello.socket
    const peer = peerResponse.parse(JSON.parse(await readSmall(hello)))
    requireValid(socket && validNonce(peer.challenge))
    verifyProof(grant.target, peer.proof, 'peer', token, clientNonce, peer.challenge)
    requireValid(Date.now() < expires)
    const body = JSON.stringify(rpc)
    const signature = proof(self.key, 'POST /rpc', token, clientNonce, peer.challenge, body)
    const response = await post(transport, agent, grant.origin + '/rpc', {
      ...headers, 'X-Challenge': peer.challenge, 'X-Proof': signature, 'A2A-Version': '1.0',
      Accept: 'text/event-stream, application/json'
    }, body, deadline, socket)
    let sequence = 0
    function verified(raw: string, signed: unknown): unknown {
      verifyProof(grant.target, signed, 'response', signature, sequence++, raw)
      requireValid(Date.now() < expires, 'Grant expired')
      const frame = responseFrame.parse(JSON.parse(raw))
      requireValid(frame.id === rpc.id)
      if (frame.error) throw new Error('RPC error ' + frame.error.code)
      return frame.result
    }

    if (response.headers['content-type'] === 'application/json') {
      const result = snapshotSchema.parse(verified(await readSmall(response), response.headers['x-proof']))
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
        const match = /^: proof ([\w-]{86})\ndata: (.+)$/.exec(pending.slice(0, end))
        pending = pending.slice(end + 2)
        requireValid(match?.[2])
        const event = streamEvent.parse(verified(match[2], match[1]))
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
    agent.destroy()
  }
}

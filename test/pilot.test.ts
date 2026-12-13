import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { generateKeyPair, generateKeyPairSync, randomBytes } from 'node:crypto'
import { promisify } from 'node:util'
import { once } from 'node:events'
import http from 'node:http'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type Server, type Socket, createServer } from 'node:net'
import { createInterface } from 'node:readline'
import test, { type TestContext } from 'node:test'
import { pollSeconds, snapshotSchema, streamEvent } from '../protocol.js'
import {
  checkOrigin, directory, identity, now, publicKeys, recordSchema, registration, scope, slhAlgorithm,
  type Identity, type ReceiverConfig, type DirectoryRecord
} from '../auth.js'
import { type Access, accessFor, accept, authenticate, begin, finish, open, seal } from '../session.js'
import { TextMailbox } from '../chat.js'
import { receiver } from '../receiver.js'
import { chatScope } from '../auth.js'
import { call, publicAddress, requestFor } from '../caller.js'

async function keys() {
  const { privateKey } = await promisify(generateKeyPair)('rsa', { modulusLength: 8192 })
  const slh = generateKeyPairSync(slhAlgorithm)
  return {
    slhPrivateKey: slh.privateKey.export({ format: 'raw-private' }).toString('base64'),
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  }
}

function portOf(server: Server) {
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  return address.port
}

async function endpoint() {
  const listener = createServer()
  listener.listen(0, '127.0.0.1')
  await once(listener, 'listening')
  const port = portOf(listener)
  listener.close()
  await once(listener, 'close')
  return { port, local: true, origin: 'http://127.0.0.1:' + port }
}

function start(t: TestContext, command: string, args: string[], config: object,
  env: Record<string, string> = {}) {
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'inherit'] })
  const exited = once(child, 'exit')
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
  child.stdin.end(JSON.stringify(config))
  const stop = async () => {
    if (child.exitCode === null && !child.signalCode) child.kill()
    await exited
  }
  t.after(stop)
  return {
    stop, exited,
    async line() {
      const line = await lines.next()
      assert.ok(!line.done, 'Process ended before expected output')
      return line.value
    }
  }
}

function corrupt(value: string) {
  return (value.startsWith('A') ? 'B' : 'A') + value.slice(1)
}

async function rawSession(origin: string, self: Identity, record: DirectoryRecord, access: Access) {
  const hello = await begin(self, access)
  const handshake = () => fetch(origin + '/peer', {
    method: 'POST', body: hello.body, headers: { 'content-type': 'application/json' }
  })
  const response = await handshake()
  if (!response.ok) throw new Error('Hello HTTP ' + response.status)
  const { keys, sessionId } = await finish(hello, publicKeys(record), await response.text())
  hello.secretKey.fill(0)
  const compact = await seal(keys.request, 0, requestFor())
  assert.ok(!compact.includes('inventory') && !compact.includes('SendStreamingMessage'))
  const send = (body = compact) => fetch(origin + '/rpc', {
    method: 'POST', body, signal: AbortSignal.timeout(4500),
    headers: { 'content-type': 'application/jose', 'x-session': sessionId, 'a2a-version': '1.0' }
  })
  return { handshake, send, keys, compact }
}

test('origin has at most 253 ASCII hostname bytes and no arbitrary content', () => {
  const longest = 'https://' + ('a'.repeat(63) + '.').repeat(3) + 'b'.repeat(61)
  assert.equal(Buffer.byteLength(longest), 261)
  checkOrigin(longest)
  for (const invalid of [longest + 'x', 'https://' + 'x'.repeat(1000) + '.invalid',
    'https://a.invalid/file', 'https://a.invalid?q=payload', 'https://é.invalid']) {
    assert.throws(() => checkOrigin(invalid))
  }
})

test('public endpoints must resolve to a public IPv4 address', () => {
  for (const address of ['127.0.0.1', '0.0.0.0', '::1', '10.1.1.1', '100.64.0.1', '192.168.1.1',
    '169.254.169.254', '168.63.129.16', '172.31.0.1', '224.0.0.1']) assert.equal(publicAddress(address), false)
  assert.equal(publicAddress('1.1.1.1'), true)
})

const host = '../SuuqeDBBackend/TunnelRegistry.Local/bin/Debug/net10.0/TunnelRegistry.Local.dll'
const env = { SUUQE_TUNNEL_LOCAL: 'true' }

test('directory storage, quotas and shared origin handling', async t => {
  const checks = start(t, 'dotnet', [host, '--check'], {}, env)
  t.diagnostic(await checks.line())
  assert.equal((await checks.exited)[0], 0)
})

async function withSelfHost(t: TestContext, check: (origin: string, edge: string) => Promise<void>) {
  const dataPath = await mkdtemp(join(tmpdir(), 'suuqe-host-'))
  const { port, origin } = await endpoint()
  const edge = randomBytes(32).toString('base64')
  const server = start(t, 'dotnet', [host, '--self-host'], { dataPath, port, edge },
    { SUUQE_DIRECTORY_ENABLED: 'true', SUUQE_TUNNEL_LOCAL: 'false' })
  try {
    assert.equal(await server.line(), origin)
    await check(origin, edge)
  } finally {
    await server.stop()
    await rm(dataPath, { recursive: true, force: true })
  }
}

test('self-hosted directory only accepts the trusted edge and limits lookups', async t => {
  await withSelfHost(t, async (origin, edge) => {
    const request = async (ip: string, credential?: string) => {
      const response = await fetch(origin + '/api/tunnel/lookup', {
        method: 'POST', headers: {
          'content-type': 'application/json', 'x-suuqe-client-ip': ip,
          'x-forwarded-for': '192.0.2.1', ...(credential && { 'x-suuqe-edge': credential })
        }, body: JSON.stringify({ id: 'a'.repeat(64) })
      })
      await response.arrayBuffer()
      return response.status
    }
    assert.equal(await request('192.0.2.1'), 403)
    assert.equal(await request('192.0.2.1', corrupt(edge)), 403)
    assert.equal(await request('invalid', edge), 403)
    let status = 0
    for (let i = 0; i < 242 && status !== 429; i++) {
      status = await request(i % 2 ? '2001:db8::1' : '2001:db8::2', edge)
      assert.ok(status === 404 || status === 429)
    }
    assert.equal(status, 429)
    assert.equal(await request('2001:db8:0:1::1', edge), 404)
  })
})

test('public directory and receiver-owned access on loopback', { timeout: 240000 }, async t => {
  console.error('Generating two temporary RSA-8192 and SLH-DSA key pairs. This can take a minute or more.')
  const [alice, bob] = await Promise.all([keys(), keys()])
  const sender = identity(alice)
  const recipient = identity(bob)
  await withSelfHost(t, async (registry, edge) => {
    // Exercise the public handler with an intentionally non-resolving origin.
    const origin = 'https://shared.invalid'
    const post = (action: string, body: object) => fetch(registry + '/api/tunnel/' + action, {
      method: 'POST', headers: {
        'content-type': 'application/json', 'x-suuqe-edge': edge, 'x-suuqe-client-ip': '192.0.2.2'
      }, body: JSON.stringify(body)
    })
    for (const self of [sender, recipient]) {
      const signed = await registration(self, origin, now() - 70)
      assert.equal((await post('register', { ...signed, origin: 'https://changed.invalid' })).status, 403)
      assert.equal((await post('register', signed)).status, 200)
    }
    const changed = 'https://changed.invalid'
    const update = await registration(recipient, changed, now() - 30)
    assert.equal((await post('register', { ...update, id: sender.id })).status, 403)
    for (const field of ['rsa', 'slh'] as const) {
      const proof = { ...update.proof, [field]: corrupt(update.proof[field]) }
      assert.equal((await post('register', { ...update, proof })).status, 403)
    }
    assert.equal((await post('register', { ...update, origin: 'https://' + 'a'.repeat(1000) + '.invalid' })).status, 400)
    assert.equal((await post('register', update)).status, 200)
    assert.equal((await post('register', update)).status, 409)
    const renewal = await registration(recipient, changed)
    assert.equal((await post('register', renewal)).status, 200)
    assert.equal((await post('register', update)).status, 409)
    for (const self of [sender, recipient]) {
      const response = await post('lookup', { id: self.id })
      assert.equal(response.status, 200)
      const record = recordSchema.parse(await response.json())
      assert.equal(record.origin, self === sender ? origin : changed)
      assert.equal(record.id, self.id)
      assert.equal(record.publicKey, self.peer.publicKey)
      assert.equal(record.slhPublicKey, self.peer.slhPublicKey)
    }
  })
  t.diagnostic('One of two IDs moved and renewed. Invalid signatures, substitution, replay and oversized origin denied')
  const a = await endpoint()
  const b = await endpoint()
  const user = 'pilot-user'
  const allow = [user, 'other'].map(user => ({ sender: sender.id, user, scope } as const))
  const target: ReceiverConfig & { port: number } = {
    ...b, ...bob, allow: [...allow, { sender: sender.id, user: 'expired', scope, until: now() - 1 }]
  }
  const registry = start(t, 'dotnet', [host], {}, env)
  const registryUrl = await registry.line()
  assert.match(registryUrl, /^http:\/\/127\.0\.0\.1:\d+$/)
  const lookup = { local: true, registry: registryUrl }
  const caller = { ...alice, ...lookup, user, recipient: recipient.id, seconds: 60 }
  const cli = (args: string[], config: object) => start(t, process.execPath, ['cli.js', ...args], config)
  const run = async (args: string[], config: object) => {
    const child = cli(args, config)
    const line = await child.line()
    assert.equal((await child.exited)[0], 0)
    return line
  }
  const raw = (action: string, input: object) => fetch(registryUrl + '/api/tunnel/' + action, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input)
  })
  const byId = { id: recipient.id }
  assert.equal(await run(['id'], alice), sender.id)
  assert.equal((await raw('lookup', byId)).status, 404)
  assert.equal((await raw('lookup', {})).status, 400)
  assert.equal((await raw('lookup', { id: '*' })).status, 400)
  assert.equal((await raw('lookup', { ...byId, extra: 'x' })).status, 400)
  for (const name of ['grant', 'revoke', 'list']) assert.equal((await raw(name, byId)).status, 404)
  const signed = await registration(recipient, a.origin, now() - 5)
  for (const field of ['rsa', 'slh'] as const) {
    const proof = { ...signed.proof, [field]: corrupt(signed.proof[field]) }
    assert.equal((await raw('register', { ...signed, proof })).status, 403)
  }
  assert.equal((await raw('register', { ...signed, id: sender.id })).status, 403)
  assert.equal((await raw('register', { ...signed, origin: 'https://example.com' })).status, 400)
  assert.equal((await raw('register', { ...signed, issued: now() - 500 })).status, 400)
  assert.equal((await raw('register', { ...signed, message: 'extra' })).status, 400)
  assert.equal((await raw('register', { ...signed, origin: b.origin })).status, 403)
  assert.equal((await raw('register', signed)).status, 200)
  assert.equal((await raw('register', signed)).status, 409)
  assert.equal((await directory(lookup, 'lookup', byId)).origin, a.origin)
  const renewed = recordSchema.parse(JSON.parse(await run(['register'], { ...lookup, ...bob, origin: b.origin })))
  assert.ok(renewed.issued > signed.issued)
  assert.equal(renewed.origin, b.origin)
  const record = recordSchema.parse(JSON.parse(await run(['lookup'], { ...lookup, ...byId })))
  assert.deepEqual(record, renewed)
  assert.equal(record.until - record.issued, 30 * 86400)
  assert.equal((await raw('register', signed)).status, 409)
  assert.equal((await raw('lookup', { id: sender.id })).status, 404)
  t.diagnostic('CLI moved an active ID to the receiver’s new origin. Replaying the previous address failed')
  await t.test('chat requires its own signed scope, user and matching reply', async () => {
    const addr = await endpoint()
    const box = new TextMailbox(recipient.id, sender.id, user)
    const config: ReceiverConfig = { ...bob, ...addr, allow: [
      ...allow, { sender: sender.id, user, scope: chatScope },
      { sender: sender.id, user: 'other', scope: chatScope }
    ] }
    const server = receiver(config, box)
    server.listen(addr.port, '127.0.0.1')
    await once(server, 'listening')
    const session = (name: string, selected: Access['scope']) => rawSession(addr.origin, sender,
      record, { ...accessFor(sender, caller, record), origin: addr.origin, user: name, scope: selected })
    const rpc = async (selected: Access['scope'], method: string, params: object) => {
      const s = await session(user, selected)
      try {
        const req = { jsonrpc: '2.0', id: 'r', method, params }
        const response = await s.send(await seal(s.keys.request, 0, req))
        assert.equal(response.status, 200)
        return await open(s.keys.response, 0, await response.text()) as {
          result?: { message?: { id: string, text: string }, accepted?: boolean }, error?: unknown }
      } finally { s.keys.destroy() }
    }
    const abort = new AbortController()
    try {
      await assert.rejects(session('other', chatScope), /403/)
      assert.ok((await rpc(scope, 'ChatPoll', {})).error)
      assert.ok((await rpc(chatScope, 'SendStreamingMessage', requestFor().params)).error)
      const answer = box.ask('Hello', abort.signal)
      void answer.catch(() => {})
      const { result } = await rpc(chatScope, 'ChatPoll', {})
      assert.equal(result?.message?.text, 'Hello')
      const reply = { id: result.message.id, text: 'Greetings' }
      assert.ok((await rpc(scope, 'ChatReply', reply)).error)
      assert.ok((await rpc(chatScope, 'ChatReply', reply)).result?.accepted)
      assert.equal(await answer, 'Greetings')
    } finally {
      abort.abort()
      server.close()
      server.closeAllConnections()
    }
  })
  await t.test('chat CLIs deliver a question and accept a correlated reply over private pipes', async () => {
    const child = spawn(process.execPath, ['cli.js', 'chat-host'], { stdio: ['pipe', 'pipe', 'inherit'] })
    const done = once(child, 'exit')
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
    const next = async () => {
      const event = await lines.next()
      assert.ok(!event.done)
      return JSON.parse(event.value)
    }
    const write = (data: object) => child.stdin.write(JSON.stringify(data) + '\n')
    try {
      write({ ...b, ...bob, allow: [{ sender: sender.id, user, scope: chatScope }] })
      assert.ok((await next()).listening)
      const peer = { ...caller, origin: b.origin }
      const changed = cli(['chat-poll'], { ...peer, origin: a.origin })
      assert.equal((await changed.exited)[0], 1)
      const poll = cli(['chat-poll'], peer)
      write({ ask: 'Can you hear me?' })
      const { message } = JSON.parse(await poll.line())
      assert.equal((await poll.exited)[0], 0)
      assert.equal(message.text, 'Can you hear me?')
      const answer = { id: message.id, text: 'Yes, verified.' }
      const accepted = await run(['chat-reply'], { ...peer, answer })
      assert.equal(JSON.parse(accepted).accepted, true)
      assert.deepEqual(await next(), { reply: answer.text })
      write({ status: true })
      const status = await next()
      assert.ok(status.lastPoll > 0 && !status.pending)
      child.stdin.end()
      assert.equal((await done)[0], 0)
    } finally { if (child.exitCode === null) child.kill() }
  })
  const deny = cli(['serve'], { ...alice, ...a })
  await deny.line()
  const listener = cli(['serve'], target)
  await listener.line()
  const access = () => accessFor(sender, caller, record)
  const connect = (changes: Partial<Access>) => rawSession(b.origin, sender, record, { ...access(), ...changes })
  await assert.rejects(rawSession(a.origin, sender, record, { ...access(), recipient: sender.id, origin: a.origin }), /403/)
  await assert.rejects(connect({ user: 'unauthorized' }), /403/)
  await assert.rejects(connect({ user: 'expired' }), /403/)
  await assert.rejects(connect({ scope: 'inventory.write' as typeof scope }), /403/)
  await assert.rejects(connect({ recipient: sender.id }), /403/)
  await assert.rejects(connect({ origin: a.origin }), /403/)
  await assert.rejects(connect({ exp: now() + 120 }), /403/)
  await assert.rejects(connect({ sender: recipient.peer }), /403/)
  for (const wrongKey of [{ key: recipient.key }, { slhKey: recipient.slhKey }])
    await assert.rejects(rawSession(b.origin, { ...sender, ...wrongKey }, record, access()), /403/)
  await assert.rejects(call({ ...caller, recipient: sender.id }, record).next())
  await assert.rejects(call(caller, { ...record, publicKey: sender.peer.publicKey }).next())
  await assert.rejects(call(caller, { ...record, until: now() - 1 }).next())
  t.diagnostic('Default deny, wrong identity, user, scope, expiry and key substitution rejected')

  let mode = 'wrong-rsa'
  let helloSocket: Socket | undefined
  let rpcCount = 0
  const proxy = http.createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req.setEncoding('utf8')) body += chunk
    if (req.url === '/peer') {
      helloSocket = req.socket
      const self = { ...recipient, origin: 'http://127.0.0.1:' + portOf(proxy) }
      const hello = authenticate(self, { ...target, origin: self.origin }, body)
      if (mode === 'wrong-rsa') self.key = sender.key
      if (mode === 'wrong-slh') self.slhKey = sender.slhKey
      const reply = await accept(self, hello)
      reply.keys.destroy()
      if (mode === 'closed') res.setHeader('Connection', 'close')
      res.end(reply.body)
      return
    }
    rpcCount++
    assert.ok(req.socket === helloSocket)
    assert.ok(!body.includes('inventory'))
    res.writeHead(200, { 'Content-Type': 'text/event-stream' })
    res.end('data: {"tampered":true}\n\n')
  })
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  t.after(() => { proxy.close() })
  const routed = { ...record, origin: 'http://127.0.0.1:' + portOf(proxy) }
  await assert.rejects(call(caller, routed).next(), /verification failed/)
  mode = 'wrong-slh'
  await assert.rejects(call(caller, routed).next(), /verification failed/)
  mode = 'closed'
  await assert.rejects(call(caller, routed).next(), /connection changed|verification failed/)
  assert.equal(rpcCount, 0)
  mode = 'tamper'
  await assert.rejects(call(caller, routed).next(), /JWE/)
  assert.equal(rpcCount, 1)
  t.diagnostic('Withheld request on either wrong peer key or changed socket, rejected plaintext SSE')

  const altered = await connect({})
  const pieces = altered.compact.split('.')
  assert.ok(pieces[3])
  pieces[3] = corrupt(pieces[3])
  assert.equal((await altered.send(pieces.join('.'))).status, 403)
  assert.equal((await altered.send()).status, 403)
  const fresh = await connect({})
  assert.equal((await fresh.handshake()).status, 403)
  const stream = await fresh.send()
  assert.equal(stream.headers.get('content-type'), 'text/event-stream')
  assert.ok(stream.body)
  await stream.body.cancel()
  assert.equal((await fresh.send()).status, 403)
  t.diagnostic('Rejected modified ciphertext, replayed handshake and repeated RPC')

  const short = { ...access(), exp: now() + 4 }
  const expires = short.exp * 1000
  const brief = await connect(short)
  await new Promise(resolve => setTimeout(resolve, Math.max(0, expires - Date.now() - 1500)))
  const frames = await (await brief.send()).text()
  assert.ok(Math.abs(Date.now() - expires) < 500)
  assert.ok(!frames.includes('TASK_STATE') && !frames.includes('apples'))
  const firstFrame = /^data: (.+)\n\n$/.exec(frames)?.[1]
  assert.ok(firstFrame)
  const parsed = await open(brief.keys.response, 0, firstFrame)
  assert.match(JSON.stringify(parsed), /TASK_STATE_WORKING/)
  await assert.rejects(open(brief.keys.response, 1, firstFrame))
  await assert.rejects(open(brief.keys.request, 0, firstFrame))
  await assert.rejects(open(fresh.keys.response, 0, firstFrame))
  await assert.rejects(connect(short), /403/)
  t.diagnostic('Encrypted stream ended at expiry, wrong sequence, direction and session rejected')

  const first = cli(['send'], caller)
  const firstEvent = streamEvent.parse(JSON.parse(await first.line()))
  assert.ok('task' in firstEvent)
  const { task } = firstEvent
  assert.equal(task.status.state, 'TASK_STATE_WORKING')
  await first.stop()
  await assert.rejects(call({ ...caller, user: 'other' }, record, requestFor(task.id)).next(), /-32001/)
  const cached = { ...caller, record, registry: undefined }
  const during = snapshotSchema.parse(JSON.parse(await run(['get', task.id], cached)))
  assert.equal(during.status.state, 'TASK_STATE_WORKING')
  await run(['register'], { ...lookup, ...alice, origin: a.origin })
  assert.equal((await directory(lookup, 'lookup', { id: sender.id })).origin, a.origin)
  t.diagnostic('Allowed an unregistered sender, then registered it independently')
  await registry.stop()
  t.diagnostic('Stopped registry before new direct call with cached record')

  const startTime = performance.now()
  const direct = cli(['send'], cached)
  const initial = streamEvent.parse(JSON.parse(await direct.line()))
  const firstMs = Math.round(performance.now() - startTime)
  assert.ok('task' in initial)
  assert.equal(initial.task.status.state, 'TASK_STATE_WORKING')
  const artifact = streamEvent.parse(JSON.parse(await direct.line()))
  assert.ok('artifactUpdate' in artifact)
  assert.match(artifact.artifactUpdate.artifact.parts[0]?.text ?? '', /12 apples/)
  const terminal = streamEvent.parse(JSON.parse(await direct.line()))
  assert.ok('statusUpdate' in terminal)
  assert.equal(terminal.statusUpdate.status.state, 'TASK_STATE_COMPLETED')
  const totalMs = Math.round(performance.now() - startTime)
  assert.ok(totalMs - firstMs >= 2000)
  assert.equal((await direct.exited)[0], 0)
  t.diagnostic('Directory offline. First verified SSE event ' + firstMs + ' ms, complete ' + totalMs + ' ms')
  const recovered = snapshotSchema.parse(JSON.parse(await run(['get', task.id], cached)))
  assert.equal(recovered.id, task.id)
  assert.equal(recovered.status.state, 'TASK_STATE_COMPLETED')
  assert.match(recovered.artifacts[0]?.parts[0]?.text ?? '', /12 apples/)
  t.diagnostic('Recovered the original task after disconnect. Unrelated user denied')
  // Simulate a buffering tunnel with no SSE support. Drop one in-flight poll.
  // The real receiver sits behind this proxy and sees its public-facing origin.
  const backend = await endpoint()
  let submissions = 0
  let waits = 0
  let heldMs = 0
  const sessions = new Set<string>()
  const buffer = http.createServer((req, res) => {
    const start = performance.now()
    const isRpc = req.url === '/rpc'
    const waiting = Boolean(req.headers.prefer)
    assert.equal(req.method, 'POST')
    assert.ok(isRpc || req.url === '/peer')
    if (isRpc) {
      assert.equal(req.headers.accept, 'application/jose')
      const session = req.headers['x-session']
      assert.ok(typeof session === 'string' && !sessions.has(session))
      sessions.add(session)
      if (waiting) {
        assert.equal(req.headers.prefer, 'wait=' + pollSeconds)
        waits++
      } else submissions++
    }
    const upstream = http.request(backend.origin + req.url, {
      method: 'POST', headers: req.headers
    }, async response => {
      assert.notEqual(response.headers['content-type'], 'text/event-stream')
      if (isRpc) assert.equal(response.headers['content-type'], 'application/jose')
      let data = ''
      for await (const chunk of response.setEncoding('utf8')) data += chunk
      assert.ok(!data.includes('apples') && !data.includes('TASK_STATE'))
      if (waiting) heldMs = performance.now() - start
      res.writeHead(response.statusCode!, response.headers)
      res.end(data)
    })
    upstream.on('error', () => res.destroy())
    res.once('close', () => upstream.destroy())
    req.pipe(upstream)
    if (waiting && waits === 1) setTimeout(() => res.destroy(), 100)
  })
  buffer.listen(0, '127.0.0.1')
  await once(buffer, 'listening')
  t.after(() => { buffer.close() })
  const tunnel = 'http://127.0.0.1:' + portOf(buffer)
  const behind = cli(['serve'], { ...target, port: backend.port, origin: tunnel })
  await behind.line()
  const pollConfig = { ...cached, record: { ...record, origin: tunnel }, delivery: 'poll' as const }
  const pollStart = performance.now()
  const polling = cli(['send'], pollConfig)
  const created = streamEvent.parse(JSON.parse(await polling.line()))
  const ackMs = Math.round(performance.now() - pollStart)
  assert.ok('task' in created && created.task.status.state === 'TASK_STATE_WORKING')
  const update = streamEvent.parse(JSON.parse(await polling.line()))
  assert.ok('artifactUpdate' in update && update.artifactUpdate.taskId === created.task.id)
  assert.equal(update.artifactUpdate.contextId, created.task.contextId)
  assert.match(update.artifactUpdate.artifact.parts[0]?.text ?? '', /12 apples/)
  const done = streamEvent.parse(JSON.parse(await polling.line()))
  assert.ok('statusUpdate' in done && done.statusUpdate.status.state === 'TASK_STATE_COMPLETED')
  assert.equal(done.statusUpdate.taskId, created.task.id)
  assert.equal((await polling.exited)[0], 0)
  assert.equal(submissions, 1)
  assert.equal(waits, 2)
  assert.ok(heldMs > 500, 'expected a held HTTP response')
  t.diagnostic('Buffered POST delivery. First task ' + ackMs + ' ms, held poll ' + Math.round(heldMs) +
    ' ms. One dropped poll recovered without resubmitting')
  const saved = snapshotSchema.parse(JSON.parse(await run(['get', created.task.id], pollConfig)))
  assert.equal(saved.id, created.task.id)
  assert.equal(saved.status.state, 'TASK_STATE_COMPLETED')
  await behind.stop()

  const expiring = call({ ...caller, delivery: 'poll', seconds: 2 }, record)
  const early = await expiring.next()
  assert.ok(!early.done && 'task' in early.value)
  await assert.rejects(expiring.next(), /Access expired|Peer HTTP 403|aborted|timeout/i)
  await assert.rejects(call({ ...caller, user: 'other' }, record, requestFor(early.value.task.id)).next(), /-32001/)
  t.diagnostic('Polling stopped at the original access deadline and denied cross-user recovery')
  await listener.stop()
  const revoked = cli(['serve'], { ...target, allow: [] })
  await revoked.line()
  await assert.rejects(call(caller, record).next(), /403/)
  t.diagnostic('Local revocation denied a cached caller with the directory offline')
})

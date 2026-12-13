import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, generateKeyPair, generateKeyPairSync, sign } from 'node:crypto'
import { promisify } from 'node:util'
import { once } from 'node:events'
import http from 'node:http'
import { type Server, type Socket, createServer } from 'node:net'
import { createInterface } from 'node:readline'
import test, { type TestContext } from 'node:test'
import { z } from 'zod'
import { snapshotSchema, streamEvent } from '../protocol.js'
import { SignJWT, decodeJwt } from 'jose'
import { directory, identity, nonce, permission, profile, slhAlgorithm, type Identity, verifyGrant } from '../auth.js'
import { accept, authenticate, begin, finish, open, seal } from '../session.js'
import { call, requestFor } from '../caller.js'

async function keys() {
  const { privateKey, publicKey } = await promisify(generateKeyPair)('rsa', { modulusLength: 8192 })
  const slh = generateKeyPairSync(slhAlgorithm)
  return {
    slhPrivateKey: slh.privateKey.export({ format: 'raw-private' }).toString('base64'),
    slhPublicKey: slh.publicKey.export({ format: 'raw-public' }).toString('base64'),
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64')
  }
}

const digest = (token: string) => createHash('sha256').update(token).digest('hex')

function portOf(server: Server) {
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  return address.port
}

type Keys = Awaited<ReturnType<typeof keys>>

async function agent(id: string, pair: Keys, issuer: Keys) {
  const listener = createServer()
  listener.listen(0, '127.0.0.1')
  await once(listener, 'listening')
  const port = portOf(listener)
  listener.close()
  await once(listener, 'close')
  return {
    id, issuerKey: issuer.publicKey, issuerSlhKey: issuer.slhPublicKey, ...pair, port, local: true, origin: 'http://127.0.0.1:' + port,
    operatorToken: nonce()
  }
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

function jwtOf(grant: string) {
  return grant.split('.').slice(0, 3).join('.')
}

function corrupt(value: string) {
  return (value.startsWith('A') ? 'B' : 'A') + value.slice(1)
}

async function rawSession(origin: string, self: Identity, token: string) {
  const hello = await begin(self, token)
  const handshake = () => fetch(origin + '/peer', {
    method: 'POST', body: hello.body, headers: { 'content-type': 'application/json' }
  })
  const response = await handshake()
  if (!response.ok) throw new Error('Hello HTTP ' + response.status)
  const grant = await verifyGrant(token, self, 'bob')
  const { keys, sessionId } = await finish(hello, grant, await response.text())
  hello.secretKey.fill(0)
  const compact = await seal(keys.request, 0, requestFor())
  assert.ok(!compact.includes('inventory') && !compact.includes('SendStreamingMessage'))
  const send = (body = compact) => fetch(origin + '/rpc', {
    method: 'POST', body, signal: AbortSignal.timeout(4500),
    headers: { 'content-type': 'application/jose', 'x-session': sessionId, 'a2a-version': '1.0' }
  })
  return { handshake, send, keys, compact }
}

test('isolated registry and two loopback agents', { timeout: 240000 }, async t => {
  console.error('Generating three temporary RSA-8192 and SLH-DSA key pairs. This can take a minute or more.')
  let ready = 0
  async function generateTestKeys() {
    const pair = await keys()
    console.error(`Test key pairs ready  ${++ready}/3`)
    return pair
  }
  const [issuer, alicePair, bobPair] = await Promise.all([generateTestKeys(), generateTestKeys(), generateTestKeys()])
  console.error('Starting the local registry and two test agents…')
  const alice = await agent('alice', alicePair, issuer)
  const bob = await agent('bob', bobPair, issuer)
  const user = 'pilot-user'
  const userToken = nonce()
  const alternate = nonce()
  const pilot = {
    signingKey: issuer.privateKey, slhSigningKey: issuer.slhPrivateKey,
    agents: [alice, bob].map(a => ({
      id: a.id, origin: a.origin, publicKey: a.publicKey, slhPublicKey: a.slhPublicKey,
      operatorHash: digest(a.operatorToken)
    })),
    permissions: [
      { sender: alice.id, recipient: bob.id, user, userHash: digest(userToken) },
      { sender: alice.id, recipient: bob.id, user: 'other', userHash: digest(alternate) }
    ]
  }
  const registry = start(t, 'dotnet', [
    '../SuuqeDBBackend/TunnelRegistry.Local/bin/Debug/net10.0/TunnelRegistry.Local.dll'
  ], pilot, { SUUQE_TUNNEL_LOCAL: 'true' })
  const registryUrl = await registry.line()
  assert.match(registryUrl, /^http:\/\/127\.0\.0\.1:\d+$/)
  const caller = { ...alice, registry: registryUrl, user, recipient: bob.id, userToken }
  const target = { ...bob, registry: registryUrl, user, sender: alice.id }
  const cli = (args: string[], config: object) => start(t, process.execPath, ['cli.js', ...args], config)
  const run = async (args: string[], config: object) => {
    const child = cli(args, config)
    const line = await child.line()
    assert.equal((await child.exited)[0], 0)
    return line
  }
  const rule = permission(caller)
  const mint = async (overrides: Partial<typeof rule> & { seconds?: number } = {}, credential = userToken) =>
    (await directory(caller, 'grant', { ...rule, ...overrides }, credential)).grant

  await assert.rejects(mint(), /403/)
  for (const wrongKey of [{ privateKey: alice.privateKey }, { slhPrivateKey: alice.slhPrivateKey }]) {
    const impostor = cli(['serve'], { ...bob, ...wrongKey })
    await impostor.line()
    await assert.rejects(directory(target, 'register', { sender: bob.id }, bob.operatorToken), /403/)
    await impostor.stop()
  }
  for (const a of [caller, target]) {
    const server = cli(['serve'], a)
    assert.match(await server.line(), /^Listening on 127\.0\.0\.1:/)
    assert.equal(await run(['register'], a), 'Registered')
  }
  const invalidRegistration = { sender: bob.id, origin: alice.origin }
  await assert.rejects(directory(target, 'register', invalidRegistration, bob.operatorToken), /400/)
  const anonymous = await fetch(registryUrl + '/api/tunnel/grant', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(rule)
  })
  assert.equal(anonymous.status, 403)
  await assert.rejects(mint({ scope: 'inventory.write' }), /403/)
  await assert.rejects(mint({ user: 'other' }), /403/)
  await assert.rejects(mint({}, alice.operatorToken), /403/)
  await assert.rejects(mint({ seconds: 61 }), /400/)
  await assert.rejects(directory(caller, 'revoke', rule, alice.operatorToken), /403/)
  t.diagnostic('Denied impersonation, caller-selected origin, invalid identity, scope and TTL')

  const grant = await mint()
  const sender = identity(alice)
  const recipient = identity(bob)
  const authority = identity({ ...alice, ...issuer })
  const jwt = jwtOf(grant)
  const issue = async (changes: object) => {
    const token = await new SignJWT({ ...decodeJwt(jwt), ...changes })
      .setProtectedHeader({ alg: 'PS384' }).sign(authority.key)
    const signature = sign(null, Buffer.from(profile + '\ngrant\n' + token), authority.slhKey)
    return token + '.' + signature.toString('base64url')
  }
  await assert.rejects(verifyGrant(jwt, sender, bob.id))
  await assert.rejects(verifyGrant(jwt + '.' + corrupt(grant.slice(jwt.length + 1)), sender, bob.id))
  await assert.rejects(verifyGrant(grant, identity({ ...alice, issuerKey: bob.publicKey }), bob.id))
  await assert.rejects(rawSession(alice.origin, sender, grant), /403/)
  for (const wrongKey of [{ key: recipient.key }, { slhKey: recipient.slhKey }])
    await assert.rejects(rawSession(bob.origin, { ...sender, ...wrongKey }, grant), /403/)
  await assert.rejects(call({ ...caller, recipient: alice.id }, grant).next())
  await assert.rejects(rawSession(bob.origin, sender, await issue({ scope: 'inventory.write' })), /403/)
  t.diagnostic('Both signatures required on registration, grants and caller proofs')

  let mode = 'wrong-rsa'
  let helloSocket: Socket | undefined
  let rpcCount = 0
  const proxy = http.createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req.setEncoding('utf8')) body += chunk
    if (req.url === '/peer') {
      helloSocket = req.socket
      const self = { ...recipient, origin: 'http://127.0.0.1:' + portOf(proxy) }
      const hello = await authenticate(self, body)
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
  const routed = await issue({ origin: 'http://127.0.0.1:' + portOf(proxy) })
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

  const altered = await rawSession(bob.origin, sender, grant)
  const pieces = altered.compact.split('.')
  assert.ok(pieces[3])
  pieces[3] = corrupt(pieces[3])
  assert.equal((await altered.send(pieces.join('.'))).status, 403)
  assert.equal((await altered.send()).status, 403)
  const fresh = await rawSession(bob.origin, sender, grant)
  assert.equal((await fresh.handshake()).status, 403)
  const stream = await fresh.send()
  assert.equal(stream.headers.get('content-type'), 'text/event-stream')
  assert.ok(stream.body)
  await stream.body.cancel()
  assert.equal((await fresh.send()).status, 403)
  t.diagnostic('Rejected modified ciphertext, replayed handshake and repeated RPC')

  const short = await mint({ seconds: 3 })
  const expires = z.int().parse(decodeJwt(jwtOf(short)).exp) * 1000
  const brief = await rawSession(bob.origin, sender, short)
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
  await assert.rejects(rawSession(bob.origin, sender, short), /403/)
  t.diagnostic('Encrypted stream ended at expiry, wrong sequence, direction and session rejected')

  const otherGrant = await mint({ user: 'other' }, alternate)
  const first = cli(['send'], caller)
  const firstEvent = streamEvent.parse(JSON.parse(await first.line()))
  assert.ok('task' in firstEvent)
  const { task } = firstEvent
  assert.equal(task.status.state, 'TASK_STATE_WORKING')
  await first.stop()
  await assert.rejects(call({ ...caller, user: 'other' }, otherGrant, requestFor(task.id)).next(), /-32001/)
  const cached = { ...caller, grant, registry: undefined, userToken: undefined }
  const during = snapshotSchema.parse(JSON.parse(await run(['get', task.id], cached)))
  assert.equal(during.status.state, 'TASK_STATE_WORKING')
  assert.equal(await run(['revoke'], target), 'Revoked')
  await assert.rejects(mint(), /403/)
  await run(['register'], target)
  await assert.rejects(mint(), /403/)
  await registry.stop()
  t.diagnostic('Revocation persisted through registration. Stopped registry before new direct call')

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
})

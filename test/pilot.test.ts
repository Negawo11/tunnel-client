import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { type KeyObject, createHash, generateKeyPairSync } from 'node:crypto'
import { once } from 'node:events'
import http from 'node:http'
import { type Server, type Socket, createServer } from 'node:net'
import { createInterface } from 'node:readline'
import test, { type TestContext } from 'node:test'
import { z } from 'zod'
import { snapshotSchema, streamEvent } from '../protocol.js'
import { SignJWT, decodeJwt } from 'jose'
import { directory, identity, nonce, permission, proof } from '../auth.js'
import { call, requestFor } from '../caller.js'

function keys() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  return {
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

async function agent(id: string, issuerKey: string) {
  const listener = createServer()
  listener.listen(0, '127.0.0.1')
  await once(listener, 'listening')
  const port = portOf(listener)
  listener.close()
  await once(listener, 'close')
  return {
    id, issuerKey, ...keys(), port, local: true, origin: 'http://127.0.0.1:' + port,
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

async function rawSession(origin: string, key: KeyObject, grant: string) {
  const clientNonce = nonce()
  const headers = {
    authorization: 'Bearer ' + grant, 'x-client-nonce': clientNonce,
    'x-proof': proof(key, 'hello', grant, clientNonce), 'content-type': 'application/json'
  }
  const hello = await fetch(origin + '/peer', { method: 'POST', headers, body: '{}' })
  if (!hello.ok) throw new Error('Hello HTTP ' + hello.status)
  const { challenge } = z.object({ challenge: z.string() }).parse(await hello.json())
  const raw = JSON.stringify(requestFor())
  const signed = proof(key, 'POST /rpc', grant, clientNonce, challenge, raw)
  return (body = raw) => fetch(origin + '/rpc', {
    method: 'POST', body, signal: AbortSignal.timeout(4500),
    headers: { ...headers, 'x-proof': signed, 'x-challenge': challenge, 'a2a-version': '1.0' }
  })
}

test('isolated registry and two loopback agents', { timeout: 30000 }, async t => {
  const issuer = keys()
  const alice = await agent('alice', issuer.publicKey)
  const bob = await agent('bob', issuer.publicKey)
  const user = 'pilot-user'
  const userToken = nonce()
  const alternate = nonce()
  const pilot = {
    signingKey: issuer.privateKey,
    agents: [alice, bob].map(a => ({
      id: a.id, origin: a.origin, publicKey: a.publicKey, operatorHash: digest(a.operatorToken)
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
  const impostor = cli(['serve'], { ...bob, ...keys() })
  await impostor.line()
  await assert.rejects(directory(target, 'register', { sender: bob.id }, bob.operatorToken), /403/)
  await impostor.stop()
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
  const aliceKey = identity(alice).key
  await assert.rejects(rawSession(alice.origin, aliceKey, grant), /403/)
  await assert.rejects(rawSession(bob.origin, identity(bob).key, grant), /403/)
  await assert.rejects(call({ ...caller, recipient: alice.id }, grant).next())
  const issuerKey = identity({ ...alice, ...issuer }).key
  // Simulate a route change and tampering between the caller and the receiver.
  // This fixture has the target key only so it can produce a valid handshake.
  const bobKey = identity(bob).key
  let mode = 'wrong-key'
  let helloSocket: Socket | undefined
  let rpcCount = 0
  const proxy = http.createServer((req, res) => {
    req.resume()
    if (req.url === '/peer') {
      helloSocket = req.socket
      const challenge = nonce()
      const key = mode === 'wrong-key' ? aliceKey : bobKey
      const clientNonce = req.headers['x-client-nonce']
      assert.ok(req.headers.authorization && typeof clientNonce === 'string')
      const signed = proof(key, 'peer', req.headers.authorization.slice(7), clientNonce, challenge)
      if (mode === 'closed') res.setHeader('Connection', 'close')
      res.end(JSON.stringify({ challenge, proof: signed }))
      return
    }
    rpcCount++
    assert.ok(req.socket === helloSocket)
    const signature = req.headers['x-proof']
    assert.ok(typeof signature === 'string')
    const signed = proof(bobKey, 'response', signature, 0, '{}')
    res.writeHead(200, { 'Content-Type': 'text/event-stream' })
    res.end(': proof ' + signed + '\ndata: {"tampered":true}\n\n')
  })
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  t.after(() => { proxy.close() })
  const routed = await new SignJWT({
    ...decodeJwt(grant), origin: 'http://127.0.0.1:' + portOf(proxy)
  }).setProtectedHeader({ alg: 'ES256' }).sign(issuerKey)
  await assert.rejects(call(caller, routed).next(), /verification failed/)
  mode = 'closed'
  await assert.rejects(call(caller, routed).next(), /connection changed|verification failed/)
  assert.equal(rpcCount, 0)
  mode = 'tamper'
  await assert.rejects(call(caller, routed).next(), /verification failed/)
  assert.equal(rpcCount, 1)
  t.diagnostic('Withheld RPC on failed proof or changed socket and rejected an altered first event')

  const wrongScope = await new SignJWT({ ...decodeJwt(grant), scope: 'inventory.write' })
    .setProtectedHeader({ alg: 'ES256' }).sign(issuerKey)
  await assert.rejects(rawSession(bob.origin, aliceKey, wrongScope), /403/)

  const send = await rawSession(bob.origin, aliceKey, grant)
  assert.equal((await send('{}')).status, 403)
  const stream = await send()
  assert.equal(stream.headers.get('content-type'), 'text/event-stream')
  assert.ok(stream.body)
  await stream.body.cancel()
  assert.equal((await send()).status, 403)
  t.diagnostic('Receiver denied wrong audience, signer, signed scope, altered request and replay')

  const short = await mint({ seconds: 2 })
  const expires = z.int().parse(decodeJwt(short).exp) * 1000
  const shortStream = await (await rawSession(bob.origin, aliceKey, short))()
  const frames = await shortStream.text()
  assert.match(frames, /TASK_STATE_WORKING/)
  assert.doesNotMatch(frames, /artifactUpdate|TASK_STATE_COMPLETED/)
  assert.ok(Math.abs(Date.now() - expires) < 500)
  await assert.rejects(rawSession(bob.origin, aliceKey, short), /403/)
  t.diagnostic('Receiver closed an open stream at expiry and denied reuse')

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

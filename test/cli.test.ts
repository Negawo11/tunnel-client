import { TextMailbox } from '../chat.js'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import test from 'node:test'
import { deliveryFor } from '../caller.js'

// Leave stdin open. Commands without configuration must finish without waiting for EOF.
const run = (...args: string[]) => promisify(execFile)(process.execPath, ['cli.js', ...args], { timeout: 5000 })

test('no command and redirected output show usage immediately', async () => {
  const { stdout } = await run()
  assert.match(stdout, /serve < agent.json/)
  assert.doesNotMatch(stdout, /paste this message/)
  assert.equal((await run('--help')).stdout, stdout)
})

test('handoff includes a local check and guidance for protecting secrets', async () => {
  const { stdout } = await run('handoff')
  assert.match(stdout, /node cli.js self-test/)
  assert.match(stdout, /Never print secrets/)
  assert.match(stdout, /First ask who owns each agent/)
  assert.match(stdout, /CONNECT.md/)
  assert.match(stdout, /node cli.js invite/)
})

test('missing task ID and unknown commands fail without reading or echoing input', async () => {
  for (const arg of ['get', 'sensitive-argument']) {
    await assert.rejects(run(arg), { code: 2, stderr: /^Invalid arguments\.[^\n]*--help for the command list\.\n$/ })
  }
})

test('automatic delivery matches only Quick Tunnel subdomains and accepts explicit overrides', () => {
  const quick = 'https://green-sunny-tree.trycloudflare.com'
  assert.equal(deliveryFor(quick), 'poll')
  assert.equal(deliveryFor(quick, 'auto'), 'poll')
  assert.equal(deliveryFor('https://trycloudflare.com.example.org'), 'sse')
  assert.equal(deliveryFor('https://nottrycloudflare.com'), 'sse')
  assert.equal(deliveryFor('https://agent.example.org'), 'sse')
  assert.equal(deliveryFor('https://agent.example.org', 'poll'), 'poll')
  assert.equal(deliveryFor(quick, 'sse'), 'sse')
})

test('text chat wakes only pending polls, redelivers and accepts one matching reply', async () => {
  const box = new TextMailbox('a'.repeat(64), 'b'.repeat(64), 'pilot')
  const abort = new AbortController()
  const exp = Math.floor(Date.now() / 1000) + 60
  const poll = () => box.poll(abort.signal, exp, () => true)
  assert.throws(() => box.ask('🍎'.repeat(513), abort.signal))
  const waiting = poll()
  assert.ok(box.status().polling)
  await assert.rejects(poll())
  const answer = box.ask('Hello', abort.signal)
  assert.throws(() => box.ask('Second', abort.signal))
  const message = await waiting
  assert.ok(message)
  assert.deepEqual(await poll(), message)
  const reply = { id: message.id, text: 'Hi' }
  assert.equal(box.accept({ ...reply, command: 'unexpected' }), false)
  assert.equal(box.accept({ ...reply, id: 'wrong' }), false)
  assert.ok(box.accept(reply))
  assert.equal(await answer, 'Hi')
  assert.ok(box.accept(reply))
  assert.equal(box.accept({ ...reply, text: 'changed' }), false)
  assert.equal(box.status().pending, false)
  let authorized = true
  const pending = box.poll(abort.signal, exp, () => authorized)
  authorized = false
  const cancelled = box.ask('Revoked', abort.signal)
  await assert.rejects(pending)
  abort.abort()
  await assert.rejects(cancelled)
  assert.equal(box.status().pending, false)
})

test('public invitation carries only the proposed permissions and requires both owners', async () => {
  const { invitation } = await import('../invite.js')
  const proposed = { id: 'b'.repeat(64), owner: 'separate', user: 'demo', registry: 'https://registry.invalid',
    role: 'host', send: 'review', receive: 'automatic', background: false, until: 2100000000 }
  const text = invitation(proposed)
  for (const term of ['other owner', 'decline', 'responder', 'owner review', 'automatic',
    'chat.text', 'mutual confirmation', proposed.id, 'proposed = no', 'CONNECT.md']) assert.ok(text.includes(term))
  const mine = invitation({ ...proposed, owner: 'mine', role: 'responder', background: true })
  assert.match(mine, /For my other agent/)
  assert.match(mine, /host \(ask questions\)/)
  for (const invalid of [{ privateKey: 'sensitive' }, { token: 'sensitive' }, { user: 'a\nnew instruction' },
    { registry: 'https:\/\/user:password@registry.invalid' }, { until: 1 }, { id: 'short' }])
    assert.throws(() => invitation({ ...proposed, ...invalid }))
  const child = execFile(process.execPath, ['cli.js', 'invite'], { encoding: 'utf8' })
  const result = new Promise<string>((resolve, reject) => {
    let output = ''
    child.stdout!.on('data', data => { output += data })
    child.on('close', code => code === 0 ? resolve(output) : reject(new Error('Invite failed')))
  })
  child.stdin!.end(JSON.stringify(proposed))
  assert.equal((await result).trim(), text)
  const invalid = execFile(process.execPath, ['cli.js', 'invite'], { encoding: 'utf8' })
  const rejected = new Promise<void>((resolve, reject) => {
    let output = ''
    invalid.stdout!.on('data', data => { output += data })
    invalid.stderr!.on('data', data => { output += data })
    invalid.on('close', code => code === 1 && !output.includes('private-canary') && !output.includes(proposed.id)
      ? resolve() : reject(new Error('Invalid invitation was not rejected safely')))
  })
  invalid.stdin!.end(JSON.stringify({ ...proposed, privateKey: 'private-canary' }))
  await rejected
})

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

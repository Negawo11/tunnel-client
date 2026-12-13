#!/usr/bin/env node
import { generateKeyPairSync, sign, verify } from 'node:crypto'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { z } from 'zod'
import {
  agentConfig, agentId, callerConfig, checkOrigin, directory, identity,
  receiverConfig, recordSchema, registration, registryConfig, slhAlgorithm
} from './auth.js'
import { checkKem } from './session.js'
import { call, deliveryFor, requestFor } from './caller.js'
import { receiver } from './receiver.js'

const serve = receiverConfig.extend({ port: z.int().min(1).max(65535) }).strict()
const register = agentConfig.extend({ ...registryConfig.shape, origin: z.string() }).strict()
const lookup = registryConfig.extend({ id: agentId }).strict()
const caller = z.union([
  callerConfig.extend({ record: recordSchema }).strict(),
  callerConfig.extend(registryConfig.shape).strict()
])

const [major = 0, minor = 0] = process.versions.node.split('.').map(Number)
const runtimeTooOld = major < 24 || (major === 24 && minor < 15)
const source = createRequire(import.meta.url)('./package.json').private === true
const command = source ? 'node cli.js' : 'tunnel-client'
const interactive = process.stdin.isTTY && process.stdout.isTTY

function handoff() {
  console.log(`Suuqe tunnel client

No command is running. No keys were created or connections opened.

Open your coding agent in ${source ? 'this folder' : 'the project with this client installed'} and paste this message.

  Help me set up the Suuqe tunnel client for the read-only pilot.
  Read ${source ? 'README.md' : 'the installed tunnel-client README'}. Use Node 24.15+ with SLH-DSA support.
  Run ${command} self-test locally.
  Tell me what is missing for sending or receiving. Ask which role
  I want before connecting. Use private config files via stdin.
  Verify peer IDs independently. Only allow the sender I approve.
  Never print secrets or ask me to paste keys or tokens into chat.

View commands with ${command} --help`)
}

function usage() {
  console.log(`Suuqe tunnel client

  ${command} self-test                   Check crypto with temporary keys
  ${command} handoff                     Show instructions for your agent
  ${command} serve < agent.json          Start a loopback receiver
  ${command} id < keys.json              Print the public agent ID
  ${command} register < register.json    Register, update or renew a signed mapping
  ${command} lookup < lookup.json        Resolve one public agent ID
  ${command} send < caller.json          Read inventory via SSE or long polling
  ${command} get TASK_ID < caller.json   Recover a task

Quick Tunnel hostnames use encrypted HTTP long polling automatically.
Use private JSON files outside the repository. No keys are generated on startup.`)
}

function progress(message: string) {
  if (process.stderr.isTTY && process.stdout.isTTY) console.error('  → ' + message)
}

async function main() {
  const [action, taskId, ...extra] = process.argv.slice(2)
  if (runtimeTooOld)
    console.error(`Node ${process.versions.node} detected. Use Node 24.15+ with OpenSSL 3.5+ for SLH-DSA.\n`)
  if (action === 'handoff' || (!action && interactive)) return handoff()
  if (!action || ['help', '--help', '-h'].includes(action)) return usage()
  if (!['self-test', 'serve', 'id', 'register', 'lookup', 'send', 'get'].includes(action) ||
      (action === 'get' ? !taskId : taskId !== undefined) || extra.length) {
    console.error('Invalid arguments. Use ' + command + ' --help for the command list.')
    process.exitCode = 2
    return
  }
  if (action !== 'self-test' && process.stdin.isTTY) {
    console.error('Missing configuration. Redirect a private JSON file into this command.')
    console.error('  ' + command + ' ' + action + (action === 'get' ? ' TASK_ID' : '') + ' < /path/to/private/config.json')
    process.exitCode = 2
    return
  }
  if (runtimeTooOld) {
    process.exitCode = 1
    return
  }
  if (action === 'self-test') {
    progress('Checking NTRU Prime key exchange…')
    await checkKem()
    progress('Generating a temporary SLH-DSA key pair and checking a signature…')
    const { publicKey, privateKey } = generateKeyPairSync(slhAlgorithm)
    const message = Buffer.from('tunnel-client self-test')
    if (!verify(null, message, publicKey, sign(null, message, privateKey))) throw new Error()
    console.log('NTRU Prime and SLH-DSA self-test passed')
    return
  }
  progress('Reading configuration from stdin until end of input…')
  let input = ''
  for await (const chunk of process.stdin.setEncoding('utf8')) {
    input += chunk
    if (input.length > 512 * 1024) throw new Error('Configuration too large')
  }
  let data: unknown
  try {
    data = JSON.parse(input)
  } catch {
    console.error('Expected one JSON configuration object on stdin.')
    process.exitCode = 2
    return
  }
  if (action === 'serve') {
    const config = serve.parse(data)
    progress('Loading agent keys and starting the loopback receiver…')
    const server = receiver(config)
    server.listen(config.port, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Missing listener')
    console.log('Listening on 127.0.0.1:' + address.port)
  } else if (action === 'id') {
    console.log(identity(agentConfig.strict().parse(data)).id)
  } else if (action === 'register') {
    const config = register.parse(data)
    checkOrigin(config.origin, config.local)
    progress('Signing the agent ID and origin with both keys…')
    const signed = await registration(identity(config), config.origin)
    console.log(JSON.stringify(await directory(config, 'register', signed)))
  } else if (action === 'lookup') {
    const config = lookup.parse(data)
    console.log(JSON.stringify(await directory(config, 'lookup', { id: config.id })))
  } else if (action === 'send' || (action === 'get' && taskId)) {
    const config = caller.parse(data)
    const record = 'record' in config ? config.record : await directory(config, 'lookup', { id: config.recipient })
    if (action === 'send') progress(deliveryFor(record.origin, config.delivery) === 'poll'
      ? 'Using encrypted HTTP long polling…' : 'Using encrypted Server-Sent Events…')
    progress('Authenticating the receiver and establishing an encrypted session…')
    let first = true
    for await (const event of call(config, record, requestFor(action === 'get' ? taskId : null))) {
      if (first) progress(action === 'get' ? 'Verified task snapshot.' : 'Receiving verified events…')
      first = false
      console.log(JSON.stringify(event))
    }
    if (action === 'send') progress('Task complete.')
  } else throw new Error('Invalid command')
}

main().catch((error: unknown) => {
  if (error instanceof Error && /^Registry HTTP [0-9]{3}$/.test(error.message)) {
    console.error(error.message)
    if (process.argv[2] === 'register' && error.message.endsWith('409'))
      console.error('Use a newer signed timestamp. Check your clock and retry after the next second.')
    process.exitCode = 1
    return
  }
  if (process.argv[2] === 'self-test') console.error('Crypto self-test failed. Check the native helper and Node crypto support.')
  else console.error('Pilot operation failed or stream incomplete')
  process.exitCode = 1
})

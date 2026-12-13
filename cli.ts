#!/usr/bin/env node
import { generateKeyPairSync, sign, verify } from 'node:crypto'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { z } from 'zod'
import { agentConfig, callerConfig, directory, permission, registryConfig, scope, slhAlgorithm } from './auth.js'
import { checkKem } from './session.js'
import { call, requestFor } from './caller.js'
import { receiver } from './receiver.js'

const field = z.string().min(1)
const serve = agentConfig.extend({ port: z.int().min(0).max(65535) })
const operator = registryConfig.extend({ id: field, operatorToken: field })
const revoke = operator.extend({ sender: field, user: field })
const caller = z.union([
  callerConfig.extend({ grant: field }),
  callerConfig.extend({ ...registryConfig.shape, userToken: field, grant: z.null().optional() })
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
  Never print secrets or ask me to paste keys or tokens into chat.

View commands with ${command} --help`)
}

function usage() {
  console.log(`Suuqe tunnel client

  ${command} self-test                   Check crypto with temporary keys
  ${command} handoff                     Show instructions for your agent
  ${command} serve < agent.json          Start a loopback receiver
  ${command} register < operator.json    Register the running receiver
  ${command} send < caller.json          Stream verified inventory results
  ${command} get TASK_ID < caller.json   Recover a task
  ${command} revoke < revoke.json        Stop issuing new grants

Use private JSON files outside the repository. No keys are generated on startup.`)
}

function progress(message: string) {
  if (process.stderr.isTTY && process.stdout.isTTY) console.error('  → ' + message)
}

async function main() {
  const [action, taskId, ...extra] = process.argv.slice(2)
  if (runtimeTooOld && !['register', 'revoke'].includes(action ?? ''))
    console.error(`Node ${process.versions.node} detected. Use Node 24.15+ with OpenSSL 3.5+ for SLH-DSA.\n`)
  if (action === 'handoff' || (!action && interactive)) return handoff()
  if (!action || ['help', '--help', '-h'].includes(action)) return usage()
  if (!['self-test', 'serve', 'register', 'revoke', 'send', 'get'].includes(action) ||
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
  if (runtimeTooOld && !['register', 'revoke'].includes(action)) {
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
  for await (const chunk of process.stdin.setEncoding('utf8')) input += chunk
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
  } else if (action === 'register') {
    const config = operator.parse(data)
    progress('Requesting endpoint verification from the registry…')
    await directory(config, action, { sender: config.id }, config.operatorToken)
    console.log('Registered')
  } else if (action === 'revoke') {
    const config = revoke.parse(data)
    const rule = { user: config.user, sender: config.sender, recipient: config.id, scope }
    progress('Revoking permission at the registry…')
    await directory(config, action, rule, config.operatorToken)
    console.log('Revoked')
  } else if (action === 'send' || (action === 'get' && taskId)) {
    const config = caller.parse(data)
    if ('userToken' in config) progress('Requesting a short-lived grant…')
    const token = 'userToken' in config
      ? (await directory(config, 'grant', permission(config), config.userToken)).grant
      : config.grant
    progress('Verifying the grant and establishing an encrypted session…')
    let first = true
    for await (const event of call(config, token, requestFor(action === 'get' ? taskId : null))) {
      if (first) progress(action === 'get' ? 'Verified task snapshot.' : 'Receiving verified events…')
      first = false
      console.log(JSON.stringify(event))
    }
    if (action === 'send') progress('Stream complete.')
  } else throw new Error('Invalid command')
}

main().catch(() => {
  if (process.argv[2] === 'self-test') console.error('Crypto self-test failed. Check the native helper and Node crypto support.')
  else console.error('Pilot operation failed or stream incomplete')
  process.exitCode = 1
})

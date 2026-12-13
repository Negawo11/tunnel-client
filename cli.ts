#!/usr/bin/env node
import { generateKeyPairSync, sign, verify } from 'node:crypto'
import { once } from 'node:events'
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

async function main() {
  const [action, taskId] = process.argv.slice(2)
  if (action === 'self-test') {
    await checkKem()
    const { publicKey, privateKey } = generateKeyPairSync(slhAlgorithm)
    const message = Buffer.from('tunnel-client self-test')
    if (!verify(null, message, publicKey, sign(null, message, privateKey))) throw new Error()
    console.log('NTRU Prime and SLH-DSA self-test passed')
    return
  }
  let input = ''
  for await (const chunk of process.stdin.setEncoding('utf8')) input += chunk
  const data: unknown = JSON.parse(input)
  if (action === 'serve') {
    const config = serve.parse(data)
    const server = receiver(config)
    server.listen(config.port, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Missing listener')
    console.log('Listening on 127.0.0.1:' + address.port)
  } else if (action === 'register') {
    const config = operator.parse(data)
    await directory(config, action, { sender: config.id }, config.operatorToken)
    console.log('Registered')
  } else if (action === 'revoke') {
    const config = revoke.parse(data)
    const rule = { user: config.user, sender: config.sender, recipient: config.id, scope }
    await directory(config, action, rule, config.operatorToken)
    console.log('Revoked')
  } else if (action === 'send' || (action === 'get' && taskId)) {
    const config = caller.parse(data)
    const token = 'userToken' in config
      ? (await directory(config, 'grant', permission(config), config.userToken)).grant
      : config.grant
    for await (const event of call(config, token, requestFor(action === 'get' ? taskId : null)))
      console.log(JSON.stringify(event))
  } else throw new Error('Invalid command')
}

main().catch(() => {
  console.error('Pilot operation failed or stream incomplete')
  process.exitCode = 1
})

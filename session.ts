import { createHash, hkdfSync } from 'node:crypto'
import { execFile } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { CompactEncrypt, compactDecrypt } from 'jose'
import { z } from 'zod'
import {
  accessScope, type CallerConfig, type DirectoryRecord, type Identity, type ReceiverConfig, agentId, decode, nonce, now,
  profile, proof, proofSchema, publicIdentity, publicKeys, requireValid, scope, userId, validNonce, verifyProof
} from './auth.js'

function resolveHelper() {
  const require = createRequire(import.meta.url)
  const pkg = require('./package.json')
  const binary = process.platform === 'win32' ? 'sntrup.exe' : 'sntrup'
  if (pkg.private === true) return fileURLToPath(new URL('./kem/' + binary, import.meta.url))

  const target = process.platform + '-' + process.arch
  const name = pkg.name.split('/')[0] + '/sntrup-' + target
  try {
    const native = require(name + '/package.json')
    if (pkg.optionalDependencies[name] === pkg.version && native.name === name && native.version === pkg.version)
      return require.resolve(name + '/kem/' + binary)
  } catch {
    // npm can omit optional packages on unsupported hosts or with --omit=optional.
  }
  throw new Error('Missing matching NTRU Prime binary for ' + target +
    '. Reinstall with --include=optional on a supported platform.')
}

const helper = resolveHelper()

// Fixed-length binary pipes keep KEM material out of argv, files and logs.
function kem(operation: 'keypair' | 'encapsulate' | 'decapsulate', input: Buffer, size: number) {
  return new Promise<Buffer>((resolve, reject) => {
    const fail = () => reject(new Error('NTRU Prime operation failed'))
    const child = execFile(helper, [operation], {
      encoding: 'buffer', maxBuffer: 4096, timeout: 5000, windowsHide: true
    }, (error, output) => {
      if (error || output.length !== size) fail()
      else resolve(output)
    })
    child.stdin?.on('error', fail)
    child.stdin?.end(input)
  })
}

export async function checkKem() {
  const pair = await kem('keypair', Buffer.alloc(0), 1158 + 1763)
  const result = await kem('encapsulate', pair.subarray(0, 1158), 1039 + 32)
  const secret = await kem('decapsulate', Buffer.concat([pair.subarray(1158), result.subarray(0, 1039)]), 32)
  requireValid(secret.equals(result.subarray(1039)))
}

const accessSchema = z.strictObject({
  sender: publicIdentity, recipient: agentId, origin: z.string(), user: userId,
  scope: accessScope, issued: z.int(), exp: z.int()
})
export type Access = z.infer<typeof accessSchema>
const helloSchema = z.strictObject({
  access: accessSchema, clientNonce: z.string(), kemKey: z.string(), proof: proofSchema
})
const replySchema = z.strictObject({
  sessionId: z.string(), ciphertext: z.string(), proof: proofSchema
})

function digest(input: string) {
  return createHash('sha512').update(input).digest('base64url')
}

export function accessFor(self: Identity, config: CallerConfig, record: DirectoryRecord): Access {
  const issued = now()
  const exp = Math.min(record.until, issued + config.seconds)
  requireValid(exp > issued)
  return {
    sender: self.peer, recipient: config.recipient, origin: record.origin, user: config.user,
    scope, issued, exp
  }
}

export async function begin(self: Identity, access: Access) {
  const clientNonce = nonce()
  const pair = await kem('keypair', Buffer.alloc(0), 1158 + 1763)
  const kemKey = pair.subarray(0, 1158).toString('base64')
  const secretKey = pair.subarray(1158)
  try {
    const body = JSON.stringify({
      access, clientNonce, kemKey, proof: await proof(self, 'hello', digest(JSON.stringify(access)), clientNonce, kemKey)
    })
    return { body, secretKey }
  } catch (error) {
    secretKey.fill(0)
    throw error
  }
}

export function authorized(config: ReceiverConfig, access: Access) {
  return config.allow.some(rule => rule.sender === access.sender.id && rule.user === access.user &&
    rule.scope === access.scope && (rule.until === undefined || rule.until >= access.exp))
}

// The requester signs a proposed access interval. Only the receiver can authorize it.
export function authenticate(self: Identity, config: ReceiverConfig, body: string) {
  const hello = helloSchema.parse(JSON.parse(body))
  const { access, clientNonce, kemKey } = hello
  const time = now()
  requireValid(validNonce(clientNonce) && access.recipient === self.id && access.origin === config.origin &&
    access.issued <= time && access.exp > time && access.exp - access.issued <= 60)
  requireValid(authorized(config, access))
  const publicKey = decode(kemKey, 1158)
  verifyProof(publicKeys(access.sender), hello.proof, 'hello', digest(JSON.stringify(access)), clientNonce, kemKey)
  return { publicKey, access, helloHash: digest(body), clientNonce }
}

export async function accept(self: Identity, hello: Awaited<ReturnType<typeof authenticate>>) {
  const sessionId = nonce()
  const result = await kem('encapsulate', hello.publicKey, 1039 + 32)
  const encoded = result.subarray(0, 1039).toString('base64')
  const sharedSecret = result.subarray(1039)
  const body = JSON.stringify({
    sessionId, ciphertext: encoded, proof: await proof(self, 'peer', hello.helloHash, sessionId, encoded)
  })
  return { body, sessionId, keys: derive(sharedSecret, hello.helloHash, body) }
}

export async function finish(hello: Awaited<ReturnType<typeof begin>>, target: ReturnType<typeof publicKeys>, body: string) {
  const peer = replySchema.parse(JSON.parse(body))
  requireValid(validNonce(peer.sessionId))
  const helloHash = digest(hello.body)
  verifyProof(target, peer.proof, 'peer', helloHash, peer.sessionId, peer.ciphertext)
  const input = Buffer.concat([hello.secretKey, decode(peer.ciphertext, 1039)])
  try {
    const secret = await kem('decapsulate', input, 32)
    return { sessionId: peer.sessionId, keys: derive(secret, helloHash, body) }
  } finally {
    input.fill(0)
  }
}

// Bind both exact handshake bodies and separate the two directions.
function derive(secret: Uint8Array, helloHash: string, reply: string) {
  const salt = createHash('sha512').update(helloHash).update(reply).digest()
  const expand = (direction: string) =>
    Buffer.from(hkdfSync('sha512', secret, salt, profile + '/' + direction, 32))
  try {
    const request = expand('request')
    const response = expand('response')
    return {
      request, response,
      destroy() {
        request.fill(0)
        response.fill(0)
      }
    }
  } finally {
    secret.fill(0)
  }
}

export type SessionKeys = ReturnType<typeof derive>

export function seal(key: Buffer, sequence: number, value: unknown) {
  return new CompactEncrypt(Buffer.from(JSON.stringify(value)))
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', typ: profile, seq: sequence })
    .encrypt(key)
}

export async function open(key: Buffer, sequence: number, compact: string): Promise<unknown> {
  const { protectedHeader, plaintext } = await compactDecrypt(compact, key, {
    keyManagementAlgorithms: ['dir'], contentEncryptionAlgorithms: ['A256GCM']
  })
  requireValid(protectedHeader.typ === profile && protectedHeader.seq === sequence)
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
}

import { createHash, hkdfSync } from 'node:crypto'
import { execFile } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { CompactEncrypt, compactDecrypt } from 'jose'
import { z } from 'zod'
import {
  type Grant, type Identity, decode, nonce, profile, proof, proofSchema, requireValid,
  validNonce, verifyGrant, verifyProof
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

const helloSchema = z.strictObject({
  token: z.string(), clientNonce: z.string(), kemKey: z.string(), proof: proofSchema
})
const replySchema = z.strictObject({
  sessionId: z.string(), ciphertext: z.string(), proof: proofSchema
})

function digest(input: string) {
  return createHash('sha512').update(input).digest('base64url')
}

export async function begin(self: Identity, token: string) {
  const clientNonce = nonce()
  const pair = await kem('keypair', Buffer.alloc(0), 1158 + 1763)
  const kemKey = pair.subarray(0, 1158).toString('base64')
  const secretKey = pair.subarray(1158)
  const body = JSON.stringify({
    token, clientNonce, kemKey, proof: await proof(self, 'hello', digest(token), clientNonce, kemKey)
  })
  return { body, secretKey }
}

export async function authenticate(self: Identity, body: string) {
  const hello = helloSchema.parse(JSON.parse(body))
  requireValid(validNonce(hello.clientNonce))
  const grant = await verifyGrant(hello.token, self, self.id)
  requireValid(grant.origin === self.origin && grant.recipientKey === self.pin &&
    grant.recipientSlhKey === self.slhPin)
  const publicKey = decode(hello.kemKey, 1158)
  verifyProof(grant.caller, hello.proof, 'hello', digest(hello.token), hello.clientNonce, hello.kemKey)
  return { publicKey, grant, helloHash: digest(body), clientNonce: hello.clientNonce }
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

export async function finish(hello: Awaited<ReturnType<typeof begin>>, grant: Grant, body: string) {
  const peer = replySchema.parse(JSON.parse(body))
  requireValid(validNonce(peer.sessionId))
  const helloHash = digest(hello.body)
  verifyProof(grant.target, peer.proof, 'peer', helloHash, peer.sessionId, peer.ciphertext)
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

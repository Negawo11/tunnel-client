import { promisify } from 'node:util'
import { type KeyObject, constants, createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto'
import { z } from 'zod'

export const profile = 'suuqe-tunnel-v3'
export const scope = 'inventory.read'
export const chatScope = 'chat.text'
export const accessScope = z.enum([scope, chatScope])
export const slhAlgorithm = 'slh-dsa-shake-256f'
export const lifetime = 30 * 86400
export const now = () => Math.floor(Date.now() / 1000)
export const nonce = () => randomBytes(32).toString('base64url')
export const validNonce = (value: unknown): value is string => typeof value === 'string' && /^[\w-]{43}$/.test(value)

const field = z.string().min(1)
export const agentId = z.string().regex(/^[0-9a-f]{64}$/)
export const userId = z.string().regex(/^[a-zA-Z0-9_-]{1,64}$/)
export const registryConfig = z.object({ registry: field, local: z.boolean().optional() })
export const agentConfig = z.object({ privateKey: field, slhPrivateKey: field })
export const receiverConfig = agentConfig.extend({
  origin: field, local: z.boolean().optional(),
  allow: z.array(z.strictObject({ sender: agentId, user: userId, scope: accessScope, until: z.int().positive().optional() }))
    .max(1024).default([])
})
export const publicIdentity = z.strictObject({ id: agentId, publicKey: field, slhPublicKey: field })
export const recordSchema = publicIdentity.extend({ origin: field, issued: z.int(), until: z.int() })
export const callerConfig = agentConfig.extend({
  recipient: agentId, user: userId, local: z.boolean().optional(),
  delivery: z.enum(['auto', 'sse', 'poll']).optional(),
  seconds: z.int().min(2).max(60).default(60)
})
export type AgentConfig = z.infer<typeof agentConfig>
export type ReceiverConfig = z.infer<typeof receiverConfig>
export type CallerConfig = z.infer<typeof callerConfig>
export type DirectoryRecord = z.infer<typeof recordSchema>
type RegistryConfig = z.infer<typeof registryConfig>

export function requireValid(ok: unknown, message = 'Peer verification failed'): asserts ok {
  if (!ok) throw new Error(message)
}

export function checkOrigin(origin: string, local?: boolean) {
  const url = new URL(origin)
  requireValid(url.origin === origin && (local === true
    ? url.protocol === 'http:' && url.hostname === '127.0.0.1' && Number(url.port) >= 1024
    : url.protocol === 'https:' && !url.port && url.hostname.length <= 253 &&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(url.hostname)),
  'Invalid origin')
}

const signAsync = promisify(sign)
const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 }

export function decode(encoded: string, size: number) {
  const bytes = Buffer.from(encoded, 'base64')
  requireValid(bytes.length === size && bytes.toString('base64') === encoded)
  return bytes
}

function checkRsa(key: KeyObject) {
  requireValid(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails?.modulusLength === 8192 &&
    key.asymmetricKeyDetails.publicExponent === 65537n)
}

// Both inputs are canonical base64 without line breaks. Match DirectoryService.cs.
function fingerprint(rsa: string, slh: string) {
  return createHash('sha256').update([profile, 'id', rsa, slh].join('\n')).digest('hex')
}

export function publicKeys(peer: z.infer<typeof publicIdentity>) {
  const { publicKey, slhPublicKey } = peer
  requireValid(fingerprint(publicKey, slhPublicKey) === peer.id)
  const key = createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' })
  checkRsa(key)
  requireValid(key.export({ format: 'der', type: 'spki' }).toString('base64') === publicKey)
  return {
    rsa: key,
    slh: createPublicKey({ format: 'raw-public', asymmetricKeyType: slhAlgorithm, key: decode(slhPublicKey, 64) })
  }
}

export function identity(config: AgentConfig) {
  const key = createPrivateKey({
    key: Buffer.from(config.privateKey, 'base64'), type: 'pkcs8', format: 'der'
  })
  checkRsa(key)
  const slhKey = createPrivateKey({
    format: 'raw-private', asymmetricKeyType: slhAlgorithm, key: decode(config.slhPrivateKey, 128)
  })
  const publicKey = createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64')
  const slhPublicKey = createPublicKey(slhKey).export({ format: 'raw-public' }).toString('base64')
  const id = fingerprint(publicKey, slhPublicKey)
  return { id, key, slhKey, peer: { id, publicKey, slhPublicKey } }
}

export type Identity = ReturnType<typeof identity>

export const proofSchema = z.strictObject({ rsa: field, slh: field })
type Proof = z.infer<typeof proofSchema>

type ProofFields =
  | ['register', id: string, origin: string, issued: string]
  | ['hello', accessHash: string, clientNonce: string, kemKey: string]
  | ['peer', helloHash: string, session: string, ciphertext: string]

export async function proof(self: Identity, ...fields: ProofFields): Promise<Proof> {
  const message = [profile, ...fields].join('\n')
  const rsa = (await signAsync('sha384', Buffer.from(message), { key: self.key, ...pss })).toString('base64')
  const signature = await signAsync(null, Buffer.from(message + '\n' + rsa), self.slhKey)
  return { rsa, slh: signature.toString('base64') }
}

export function verifyProof(keys: ReturnType<typeof publicKeys>, signed: Proof, ...fields: ProofFields) {
  const message = [profile, ...fields].join('\n')
  requireValid(verify('sha384', Buffer.from(message), { key: keys.rsa, ...pss }, decode(signed.rsa, 1024)))
  requireValid(verify(null, Buffer.from(message + '\n' + signed.rsa), keys.slh, decode(signed.slh, 49856)))
}

export async function registration(self: Identity, origin: string, issued = now()) {
  return { ...self.peer, origin, issued, proof: await proof(self, 'register', self.id, origin, String(issued)) }
}

export function validateRecord(record: DirectoryRecord, id: string, local?: boolean) {
  checkOrigin(record.origin, local)
  requireValid(record.id === id && record.issued <= now() + 30 &&
    record.until === record.issued + lifetime && record.until > now())
  return publicKeys(record)
}

export async function directory(config: RegistryConfig, action: 'register' | 'lookup',
  body: Awaited<ReturnType<typeof registration>> | { id: string }) {
  checkOrigin(config.registry, config.local)
  const response = await fetch(config.registry + '/api/tunnel/' + action, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(8000)
  })
  if (!response.ok) throw new Error('Registry HTTP ' + response.status)
  let text = ''
  for await (const chunk of response.body ?? []) {
    requireValid(text.length + chunk.length <= 4096)
    text += Buffer.from(chunk).toString('latin1')
  }
  const record = recordSchema.parse(JSON.parse(text))
  validateRecord(record, body.id, config.local)
  if ('origin' in body) requireValid(record.origin === body.origin && record.issued === body.issued)
  return record
}

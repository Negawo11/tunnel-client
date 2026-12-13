import { promisify } from 'node:util'
import { type KeyObject, constants, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto'
import { jwtVerify } from 'jose'
import { z } from 'zod'

const field = z.string().min(1)
export const registryConfig = z.object({ registry: field, local: z.boolean().optional() })
export const agentConfig = z.object({
  id: field, origin: field, privateKey: field, issuerKey: field,
  slhPrivateKey: field, issuerSlhKey: field, local: z.boolean().optional()
})
export const callerConfig = agentConfig.extend({ recipient: field, user: field })
export type AgentConfig = z.infer<typeof agentConfig>
export type CallerConfig = z.infer<typeof callerConfig>
type RegistryConfig = z.infer<typeof registryConfig>

interface Permission {
  sender: string
  recipient: string
  user: string
  scope: string
}

export const scope = 'inventory.read'
export const nonce = () => randomBytes(32).toString('base64url')
export const validNonce = (value: unknown): value is string => typeof value === 'string' && /^[\w-]{43}$/.test(value)

export function requireValid(ok: unknown, message = 'Peer verification failed'): asserts ok {
  if (!ok) throw new Error(message)
}

export function checkOrigin(origin: string, local?: boolean) {
  const url = new URL(origin)
  requireValid(url.origin === origin && (local === true
    ? url.protocol === 'http:' && url.hostname === '127.0.0.1' && Number(url.port) >= 1024
    : url.protocol === 'https:' && !url.port && /^[a-z0-9.-]+\.[a-z]+$/.test(url.hostname)),
  'Invalid origin')
}

export const profile = 'suuqe-tunnel-v2'
export const slhAlgorithm = 'slh-dsa-shake-256f'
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

function publicKeys(rsa: string, slh: string) {
  const key = createPublicKey({ key: Buffer.from(rsa, 'base64'), format: 'der', type: 'spki' })
  checkRsa(key)
  requireValid(key.export({ format: 'der', type: 'spki' }).toString('base64') === rsa)
  return {
    rsa: key,
    slh: createPublicKey({ format: 'raw-public', asymmetricKeyType: slhAlgorithm, key: decode(slh, 64) })
  }
}

export function identity(config: AgentConfig) {
  checkOrigin(config.origin, config.local)
  const key = createPrivateKey({
    key: Buffer.from(config.privateKey, 'base64'), type: 'pkcs8', format: 'der'
  })
  checkRsa(key)
  const slhKey = createPrivateKey({
    format: 'raw-private', asymmetricKeyType: slhAlgorithm, key: decode(config.slhPrivateKey, 128)
  })
  return {
    id: config.id, origin: config.origin, key, slhKey,
    issuer: publicKeys(config.issuerKey, config.issuerSlhKey),
    pin: createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64'),
    slhPin: createPublicKey(slhKey).export({ format: 'raw-public' }).toString('base64')
  }
}

export type Identity = ReturnType<typeof identity>

const grantSchema = z.object({
  profile: z.literal(profile),
  sub: field, aud: field, scope: z.literal(scope), sender: field,
  senderKey: field, senderSlhKey: field, recipientKey: field, recipientSlhKey: field,
  origin: field, jti: field, iat: z.int(), exp: z.int()
})

export type Grant = Awaited<ReturnType<typeof verifyGrant>>

export async function verifyGrant(token: string, self: Identity, recipient: string) {
  const parts = token.split('.')
  const tail = parts.pop()
  requireValid(parts.length === 3 && tail && tail.length === 66475)
  const jwt = parts.join('.')
  const { payload } = await jwtVerify(jwt, self.issuer.rsa, {
    algorithms: ['PS384'], issuer: 'suuqe-tunnel-pilot', audience: recipient,
    requiredClaims: ['exp', 'iat', 'sub', 'jti'], maxTokenAge: 60
  })
  const signature = Buffer.from(tail, 'base64url')
  requireValid(signature.length === 49856 && signature.toString('base64url') === tail &&
    verify(null, Buffer.from([profile, 'grant', jwt].join('\n')), self.issuer.slh, signature))
  const grant = grantSchema.parse(payload)
  requireValid(grant.exp > grant.iat && grant.exp - grant.iat <= 60)
  return {
    ...grant, caller: publicKeys(grant.senderKey, grant.senderSlhKey),
    target: publicKeys(grant.recipientKey, grant.recipientSlhKey)
  }
}

export const proofSchema = z.strictObject({ rsa: field, slh: field })
type Proof = z.infer<typeof proofSchema>

// Fields are fixed-format. The second signature also authenticates the first.
type ProofFields =
  | ['register', id: string, origin: string, nonce: string, rsa: string, slh: string]
  | ['hello', grantHash: string, clientNonce: string, kemKey: string]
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

type Registration = { sender: string }
type GrantRequest = Permission & { seconds?: number }

export function directory(config: RegistryConfig, action: 'grant', body: GrantRequest,
  credential: string): Promise<{ grant: string }>
export function directory(config: RegistryConfig, action: 'register', body: Registration,
  credential: string): Promise<{ registered: string }>
export function directory(config: RegistryConfig, action: 'revoke', body: Permission,
  credential: string): Promise<{ revoked: true }>
export async function directory(config: RegistryConfig, action: 'grant' | 'register' | 'revoke',
  body: Registration | GrantRequest, credential: string) {
  checkOrigin(config.registry, config.local)
  requireValid(validNonce(credential), 'Missing pilot credential')
  const response = await fetch(config.registry + '/api/tunnel/' + action, {
    method: 'POST', headers: {
      authorization: 'Bearer ' + credential, 'content-type': 'application/json'
    },
    body: JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(8000)
  })
  if (!response.ok) throw new Error('Registry HTTP ' + response.status)
  const data: unknown = await response.json()
  switch (action) {
    case 'grant': return z.object({ grant: z.string().min(1) }).parse(data)
    case 'register': return z.object({ registered: z.string() }).parse(data)
    case 'revoke': return z.object({ revoked: z.literal(true) }).parse(data)
  }
}

export function permission(config: Pick<CallerConfig, 'id' | 'user' | 'recipient'>): Permission {
  return { user: config.user, sender: config.id, recipient: config.recipient, scope }
}

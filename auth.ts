import { type KeyObject, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto'
import { jwtVerify } from 'jose'
import { z } from 'zod'

const field = z.string().min(1)
export const registryConfig = z.object({ registry: field, local: z.boolean().optional() })
export const agentConfig = z.object({
  id: field, origin: field, privateKey: field, issuerKey: field, local: z.boolean().optional()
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

function publicKey(encoded: string) {
  const key = createPublicKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'spki' })
  requireValid(key.asymmetricKeyDetails?.namedCurve === 'prime256v1')
  return key
}

export function identity(config: AgentConfig) {
  checkOrigin(config.origin, config.local)
  const key = createPrivateKey({
    key: Buffer.from(config.privateKey, 'base64'), type: 'pkcs8', format: 'der'
  })
  requireValid(key.asymmetricKeyDetails?.namedCurve === 'prime256v1')
  return {
    id: config.id, origin: config.origin, key, issuer: publicKey(config.issuerKey),
    pin: createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64')
  }
}

export type Identity = ReturnType<typeof identity>

const grantSchema = z.object({
  iss: z.literal('suuqe-tunnel-pilot'),
  sub: z.string().min(1),
  aud: z.string().min(1),
  scope: z.literal(scope),
  sender: z.string().min(1),
  senderKey: z.string(),
  recipientKey: z.string(),
  origin: z.string(),
  jti: z.string().min(1),
  iat: z.int(),
  exp: z.int()
})

export type Grant = Awaited<ReturnType<typeof verifyGrant>>

export async function verifyGrant(token: string, self: Identity, recipient: string) {
  const { payload } = await jwtVerify(token, self.issuer, {
    algorithms: ['ES256'], issuer: 'suuqe-tunnel-pilot', audience: recipient,
    requiredClaims: ['exp', 'iat', 'sub', 'jti'], maxTokenAge: 60
  })
  const grant = grantSchema.parse(payload)
  requireValid(grant.exp > grant.iat && grant.exp - grant.iat <= 60)
  return { ...grant, caller: publicKey(grant.senderKey), target: publicKey(grant.recipientKey) }
}

// Each domain has fixed fields. Only the last field can contain arbitrary bytes.
type ProofFields =
  | ['register', id: string, origin: string, nonce: string]
  | ['hello', token: string, clientNonce: string]
  | ['peer', token: string, clientNonce: string, challenge: string]
  | ['POST /rpc', token: string, clientNonce: string, challenge: string, body: string]
  | ['response', signature: string, sequence: number, body: string]

function transcript(fields: ProofFields) {
  return Buffer.from(fields.join('\n'), 'utf8')
}

export function proof(key: KeyObject, ...fields: ProofFields) {
  return sign('sha256', transcript(fields), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url')
}

export function verifyProof(key: KeyObject, signature: unknown, ...fields: ProofFields): asserts signature is string {
  requireValid(typeof signature === 'string' && /^[\w-]{86}$/.test(signature) &&
    verify('sha256', transcript(fields), { key, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url')))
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

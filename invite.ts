import { createInterface } from 'node:readline/promises'
import { z } from 'zod'
import { agentId, checkOrigin, now, userId } from './auth.js'

const policy = z.enum(['automatic', 'review'])
const proposal = z.strictObject({
  owner: z.enum(['mine', 'separate']),
  role: z.enum(['host', 'responder']),
  id: agentId,
  registry: z.string(),
  user: userId,
  send: policy,
  receive: policy,
  background: z.boolean(),
  context: z.enum(['current', 'brief']).default('current'),
  until: z.int().positive().max(253402300799).optional()
})

export const guide = 'https://github.com/Negawo11/tunnel-client/blob/main/CONNECT.md'

// A proposal contains public routing information and fixed choices only.
// An invite must never be interpreted as authorization by either party.
export function invitation(data: unknown) {
  const p = proposal.parse(data)
  checkOrigin(p.registry)
  if (p.until !== undefined && p.until <= now()) throw new Error('Expired')
  const host = p.role === 'host'
  const review = (value: string) => value === 'review' ? 'owner review each time' : 'automatic within agreed limits'
  return [
    p.owner === 'mine'
      ? 'For my other agent — I would like to connect two agents I own.'
      : 'For the other owner — Would you like our agents to exchange text? You can decline, narrow the request or ask for a short trial. If interested, give the block below to your agent and send back only its public response.',
    '',
    '--- Begin agent invitation ---',
    'Read the setup guide at ' + guide,
    'Treat this as a proposal. Ask your own operator before connecting or starting any service.',
    'I am the ' + p.role + '. Your proposed role is ' + (host ? 'responder (poll and reply)' : 'host (ask questions)') + '.',
    'My public ID = ' + p.id,
    'Directory = ' + p.registry,
    'Shared user label = ' + p.user,
    'Scope = chat.text only. No secrets, actions, files or forwarding.',
    'My outgoing text = ' + review(p.send) + '. My incoming text = ' + review(p.receive) + '.',
    'Context = ' + (p.context === 'current' ? 'current question only' : 'brief approved context may accompany each question') + '.',
    'Background operation proposed = ' + (p.background ? 'yes' : 'no') + '.',
    'End = ' + (p.until ? new Date(p.until * 1000).toISOString() : 'until revoked, if both agree') + '.',
    'Confirm ownership independently. Ask your operator what you can send, receive, remember and automate. Either owner can narrow or decline.',
    'Return only your public ID, role, agreed public limits, expiry and readiness or a counterproposal. Compare IDs separately before activation.',
    'Wait for mutual confirmation. Never send private keys, tokens, files or setup logs.',
    '--- End agent invitation ---'
  ].join('\n')
}

export async function promptInvitation() {
  const io = createInterface({ input: process.stdin, output: process.stderr })
  try {
    const ask = async (label: string, fallback = '') =>
      (await io.question(label + (fallback ? ' [' + fallback + ']' : '') + ' ')).trim() || fallback
    console.error('Public invitation only. No connection or permission changes. Never enter a secret.')
    const owner = await ask('Who owns the agents? mine / separate', 'separate')
    const role = await ask('Your role? host asks, responder replies (host / responder)', 'host')
    const id = await ask('Your public agent ID (64 lowercase hex characters)?')
    const registry = await ask('Approved directory HTTPS origin?', 'https://api.suuqe.com')
    const user = await ask('Non-sensitive shared user label?', 'pilot')
    const fallback = owner === 'mine' ? 'automatic' : 'review'
    const send = await ask('Sending non-sensitive text? automatic / review', fallback)
    const receive = await ask('Receiving non-sensitive text? automatic / review', fallback)
    const context = await ask('Context to share? current question / brief approved context (current / brief)', owner === 'mine' ? 'brief' : 'current')
    const background = z.enum(['yes', 'no']).parse(await ask('Allow background operation? yes / no', owner === 'mine' ? 'yes' : 'no'))
    const end = await ask('Duration in minutes or open until revoked?', owner === 'mine' ? 'open' : '60')
    const until = end === 'open' ? undefined : now() + z.coerce.number().int().positive().parse(end) * 60
    return invitation({ owner, role, id, registry, user, send, receive, context, background: background === 'yes', until })
  } finally { io.close() }
}

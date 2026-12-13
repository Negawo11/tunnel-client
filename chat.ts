import { createHash, randomUUID } from 'node:crypto'
import { z } from 'zod'
import { agentId, chatScope, now, requireValid, userId } from './auth.js'
import type { Access } from './session.js'

export const chatText = z.string().refine(s => !!s.trim() && Buffer.from(s).toString() === s &&
  Buffer.byteLength(s) <= 2048 && !/[\u0000-\u0008\u000b-\u001f\u007f]/.test(s))
export const chatReply = z.strictObject({ id: z.uuid(), text: chatText })
const messageSchema = chatReply.extend({ expires: z.int().positive() })
export const chatPollResult = z.strictObject({ message: messageSchema.nullable() })
export const chatReceipt = z.strictObject({ accepted: z.literal(true) })
type Message = z.infer<typeof messageSchema>
export type ChatResult = { message: Message | null } | { accepted: true }
const hash = (s: string) => createHash('sha256').update(s).digest('hex')

// One local conversation. The remote peer can only reply to a delivered question.
// Keep a bounded set of reply digests so a lost acknowledgement is safe to retry.
export class TextMailbox {
  private current?: { message: Message, delivered: boolean, finish: (reply?: string) => void }
  private receipts = new Map<string, string>()
  private wake?: () => void
  private lastPoll = 0

  constructor(readonly recipient: string, readonly sender: string, readonly user: string) {
    agentId.parse(sender)
    agentId.parse(recipient)
    userId.parse(user)
  }

  matches(a: Access) {
    return a.scope === chatScope && a.user === this.user && a.sender.id === this.sender &&
      a.recipient === this.recipient && a.exp > now()
  }

  status() {
    return { polling: !!this.wake, lastPoll: this.lastPoll, pending: !!this.current }
  }

  ask(text: string, signal: AbortSignal) {
    chatText.parse(text)
    requireValid(!this.current && !signal.aborted, 'Mailbox busy or cancelled')
    const message = { id: randomUUID(), text, expires: now() + 300 }
    return new Promise<string>((resolve, reject) => {
      const abort = () => finish()
      const finish = (answer?: string) => {
        clearTimeout(timer)
        signal.removeEventListener('abort', abort)
        this.current = undefined
        if (answer === undefined) reject(new Error('Conversation expired or cancelled'))
        else resolve(answer)
      }
      const timer = setTimeout(abort, message.expires * 1000 - Date.now())
      signal.addEventListener('abort', abort, { once: true })
      this.current = { message, delivered: false, finish }
      this.wake?.()
    })
  }

  async poll(signal: AbortSignal, exp: number, allowed: () => boolean) {
    requireValid(!this.wake && !signal.aborted && allowed())
    this.lastPoll = now()
    if (!this.current) {
      await new Promise<void>(resolve => {
        const done = () => {
          clearTimeout(timer)
          signal.removeEventListener('abort', done)
          this.wake = undefined
          resolve()
        }
        const timer = setTimeout(done, Math.min(35000, exp * 1000 - Date.now() - 500))
        this.wake = done
        signal.addEventListener('abort', done, { once: true })
      })
    }
    requireValid(!signal.aborted && now() < exp && allowed())
    const item = this.current
    if (!item || item.message.expires <= now()) return null
    item.delivered = true
    return item.message
  }

  accept(input: unknown) {
    const parsed = chatReply.safeParse(input)
    if (!parsed.success) return false
    const { id, text } = parsed.data
    const digest = hash(text)
    if (this.receipts.has(id)) return this.receipts.get(id) === digest
    const item = this.current
    if (!item?.delivered || item.message.id !== id || item.message.expires <= now()) return false
    this.receipts.set(id, digest)
    if (this.receipts.size > 128) this.receipts.delete(this.receipts.keys().next().value!)
    item.finish(text)
    return true
  }
}

import type { ChatResult } from './chat.js'
import { z } from 'zod'

export const rpcId = z.union([z.string(), z.int()])
export const envelope = z.object({ jsonrpc: z.literal('2.0'), id: rpcId })
export const request = envelope.extend({ method: z.string(), params: z.unknown() })

export const getParams = z.object({ id: z.string().min(1) })
export const sendParams = z.object({
  message: z.object({
    role: z.literal('ROLE_USER'),
    messageId: z.string().min(1),
    taskId: z.never().optional(),
    parts: z.tuple([z.object({ text: z.literal('inventory') })])
  })
})

export const immediateParams = sendParams.extend({
  configuration: z.strictObject({ returnImmediately: z.literal(true) })
})
export const pollSeconds = 15

export type Request = z.infer<typeof envelope> & (
  | { method: 'GetTask', params: z.infer<typeof getParams> }
  | { method: 'SendMessage', params: z.infer<typeof immediateParams> }
  | { method: 'SendStreamingMessage', params: z.infer<typeof sendParams> }
)

export const working = 'TASK_STATE_WORKING'
export const completed = 'TASK_STATE_COMPLETED'
const artifact = z.object({
  artifactId: z.string().min(1),
  parts: z.array(z.object({ text: z.string() })).min(1)
})
export const snapshotSchema = z.object({
  id: z.string().min(1),
  contextId: z.string().min(1),
  status: z.object({ state: z.enum([working, completed]) }),
  artifacts: z.array(artifact)
})
export type Snapshot = z.infer<typeof snapshotSchema>

const update = z.object({ taskId: z.string().min(1), contextId: z.string().min(1) })
export const taskResult = z.strictObject({ task: snapshotSchema })
export const streamEvent = z.union([
  taskResult,
  z.strictObject({ artifactUpdate: update.extend({ artifact, lastChunk: z.boolean() }) }),
  z.strictObject({ statusUpdate: update.extend({ status: snapshotSchema.shape.status }) })
])
export type StreamEvent = z.infer<typeof streamEvent>

export const rpcError = z.object({ code: z.int(), message: z.string() })
export const responseFrame = envelope.extend({
  error: rpcError.optional(),
  result: z.unknown().optional()
})
export type RpcReply =
  | { jsonrpc: '2.0', id: string | number | null, error: z.infer<typeof rpcError> }
  | (z.infer<typeof envelope> & { result: Snapshot | z.infer<typeof taskResult> | ChatResult })

// Adapted from @deepseek-ai/dsh-tool-bash 0.2.0-rc.2 (MIT). See licenses/deepseek-harness/LICENSE.
/** Per-call widening follows the pinned host approval vocabulary; grants are never cached. */
import type { ShellContext, ShellCall, ShellPolicy } from './types.js'
import { BashArgumentError } from './argument-error.js'
import { BASH_TOOL_NAME } from './constants.js'
import { sameAuthority } from '../authority-paths.js'
import { formatGuardApprovalReason, type GuardDecision } from './command-guard.js'
import { formatApprovalText, type ApprovalCommand, type ApprovalTextInput } from './approval-text.js'

const modes: ShellPolicy['mode'][] = ['read-only', 'workspace-write', 'danger-full-access']
type EscalationArgs = Record<string, unknown> & { sandbox_permissions?: 'workspace-write' | 'danger-full-access'; justification?: string }

export function validateBashEscalation(args: Record<string, unknown>, standing: ShellPolicy): asserts args is EscalationArgs {
  const target = args.sandbox_permissions
  const reason = args.justification
  if (target !== undefined && target !== 'workspace-write' && target !== 'danger-full-access') {
    throw new BashArgumentError('invalid sandbox_permissions: expected workspace-write or danger-full-access', 'sandbox_permissions')
  }
  if (reason !== undefined && typeof reason !== 'string') throw new BashArgumentError('invalid justification: expected a string', 'justification')
  if (target === undefined && reason?.trim()) throw new BashArgumentError('invalid justification: requires sandbox_permissions', 'justification')
  if (target !== undefined && target !== standing.mode && !reason?.trim()) {
    throw new BashArgumentError('invalid justification: a different sandbox_permissions mode requires a non-empty reason', 'justification')
  }
  if (target !== undefined && modes.indexOf(target) < modes.indexOf(standing.mode)) {
    throw new BashArgumentError('invalid sandbox_permissions: the requested mode is narrower than the current mode', 'sandbox_permissions')
  }
}

export function assertBashAuthority(ctx: ShellContext, exec: ShellCall, standing: ShellPolicy): void {
  const current = exec.agent && ctx.get('sandboxPolicy')?.resolve({ session: exec.agent.session })
  if (!current || !sameAuthority(current, standing)) {
    throw new Error('AUTHORITY_CHANGED: session policy changed while approval was pending; no command executed.')
  }
}

async function requestOnce(ctx: ShellContext, args: EscalationArgs, exec: ShellCall,
  prefix: 'APPROVAL' | 'COMMAND_GUARD', reason: string, text: ApprovalTextInput): Promise<void> {
  const { signal, agent, callId } = exec
  signal?.throwIfAborted()
  let outcome: string = 'unavailable'
  let onAbort!: () => void
  const cancellation = new Promise<string>(resolve => { onAbort = () => resolve('cancelled') })
  signal?.addEventListener('abort', onAbort, { once: true })
  try {
    const approval = ctx.get('approval')
    if (agent && approval?.request) {
      // These are the validated tool arguments, before cwd resolution and timeout clamping.
      const argumentsJson = JSON.stringify(args)
      const { displayReason } = formatApprovalText(text)
      outcome = await Promise.race([approval.request({ agent, callId, toolName: BASH_TOOL_NAME,
        reason, displayReason, argumentsJson, signal }), cancellation])
    }
  } catch {
    signal?.throwIfAborted()
    throw new Error(`${prefix}_ERROR: approval request failed; no command executed.`)
  } finally {
    signal?.removeEventListener('abort', onAbort)
  }
  signal?.throwIfAborted()
  if (outcome === 'allowed-once') return
  const result = outcome === 'rejected' || outcome === 'cancelled' ? outcome : 'unavailable'
  throw new Error(`${prefix}_${result.toUpperCase()}: approval was ${result}; no command executed.`)
}

export async function approveBashPolicy(ctx: ShellContext, args: EscalationArgs, exec: ShellCall,
  standing: ShellPolicy, command: ApprovalCommand): Promise<ShellPolicy> {
  validateBashEscalation(args, standing)
  if (args.sandbox_permissions === undefined || args.sandbox_permissions === standing.mode) return standing
  const reason = args.justification!
  await requestOnce(ctx, args, exec, 'APPROVAL', reason, { ...command, kind: 'sandbox-escalation',
    mode: standing.mode, targetMode: args.sandbox_permissions, justification: reason })
  assertBashAuthority(ctx, exec, standing)
  return { ...standing, mode: args.sandbox_permissions }
}

export async function approveBashGuard(ctx: ShellContext, args: EscalationArgs, exec: ShellCall,
  decision: GuardDecision, mode: ShellPolicy['mode'], command: ApprovalCommand): Promise<void> {
  const { reason, displayReason: reasons } = formatGuardApprovalReason(decision)
  await requestOnce(ctx, args, exec, 'COMMAND_GUARD', reason, { ...command, kind: 'command-guard', mode, reasons })
}

import type { ShellExecutionSpec, ShellPolicy } from './types.js'

export type ApprovalCommand = Pick<ShellExecutionSpec, 'command' | 'scriptPath'>
type LocalizedReason = { en: string; zh: string }
type Mode = ShellPolicy['mode']

export type ApprovalTextInput = ApprovalCommand & { mode: Mode } & (
  | { kind: 'approval-required' }
  | { kind: 'sandbox-escalation'; targetMode: Mode; justification: string }
  | { kind: 'command-guard'; reasons: LocalizedReason }
)

const COMMAND_MAX_BYTES = 160
const ELLIPSIS = '…'
const LINE_BREAK = /\r\n|[\r\n\u0085\u2028\u2029]/g
const CONTROL_LABELS = new Map([
  ['\u200B', '[ZWSP]'], ['\u200C', '[ZWNJ]'], ['\u200D', '[ZWJ]'],
  ['\u200E', '[LRM]'], ['\u200F', '[RLM]'], ['\u2060', '[WJ]'], ['\uFEFF', '[BOM]'],
  ['\u202A', '[LRE]'], ['\u202B', '[RLE]'], ['\u202C', '[PDF]'],
  ['\u202D', '[LRO]'], ['\u202E', '[RLO]'], ['\u2066', '[LRI]'],
  ['\u2067', '[RLI]'], ['\u2068', '[FSI]'], ['\u2069', '[PDI]'],
])

function escapeCharacter(character: string): string {
  const label = CONTROL_LABELS.get(character)
  if (label) return label
  // Escape remaining controls, format characters and lone UTF-16 surrogates as one unit.
  if (!/[\p{Cc}\p{Cf}\p{Cs}]/u.test(character)) return character
  const hex = character.codePointAt(0)!.toString(16)
  return character.length === 1 ? `\\u${hex.padStart(4, '0')}` : `\\u{${hex}}`
}

function commandPreview(input: ApprovalCommand): string {
  const firstBreak = input.command?.search(LINE_BREAK) ?? -1
  const script = input.scriptPath
  const command = input.command?.slice(0, firstBreak === -1 ? undefined : firstBreak)
    ?? (script === undefined ? '' : `bash ${script.replace(LINE_BREAK, '\n')}`)
  let preview = '$ '
  let bytes = Buffer.byteLength(preview)
  let ellipsisOffset = preview.length
  const ellipsisBudget = COMMAND_MAX_BYTES - Buffer.byteLength(ELLIPSIS)
  for (const character of command) {
    const visible = character === '\n' ? '\\n' : escapeCharacter(character)
    bytes += Buffer.byteLength(visible)
    if (bytes > COMMAND_MAX_BYTES) return preview.slice(0, ellipsisOffset) + ELLIPSIS
    preview += visible
    // Record the boundary only after adding the entire code point or label.
    if (bytes <= ellipsisBudget) ellipsisOffset = preview.length
  }
  return preview
}

function singleLine(text: string): string {
  return Array.from(text.replace(LINE_BREAK, ' '), escapeCharacter).join('').replace(/\s+/gu, ' ').trim()
}

/** Format the localized client prompt. The caller supplies the audit reason separately. */
export function formatApprovalText(input: ApprovalTextInput) {
  const command = commandPreview(input)
  let mode: string = input.mode
  let reasons: LocalizedReason
  switch (input.kind) {
    case 'approval-required':
      reasons = { en: 'Approve command', zh: '确认执行' }
      break
    case 'sandbox-escalation': {
      const justification = singleLine(input.justification)
      const suffix = justification ? ` · ${justification}` : ''
      reasons = { en: `Raise permissions${suffix}`, zh: `提权${suffix}` }
      mode = `${input.mode} → ${input.targetMode}`
      break
    }
    case 'command-guard':
      reasons = { en: singleLine(input.reasons.en) || 'Confirm high-risk command', zh: singleLine(input.reasons.zh) || '确认高危命令' }
      break
  }
  const en = `${command}\n${reasons.en}\n${mode} · Confirmation required`
  const zh = `${command}\n${reasons.zh}\n${mode} · 需确认`
  return { en, zh, displayReason: { en, zh } }
}

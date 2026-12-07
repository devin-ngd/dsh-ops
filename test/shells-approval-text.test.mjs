import { formatApprovalText } from '../lib/shells/approval-text.js'
import { assert, report, test } from './lib/harness.mjs'

const commandText = command => formatApprovalText({ kind: 'approval-required', command, mode: 'workspace-write' })
const controls = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/u

function checkText({ en, zh, displayReason }) {
  assert.deepEqual(displayReason, { en, zh })
  for (const text of [en, zh, displayReason.en, displayReason.zh]) {
    const lines = text.split('\n')
    assert.equal(lines.length, 3)
    assert.ok(lines.every(line => line.trim()))
    for (const line of lines) assert.doesNotMatch(line, /[\p{Cc}\p{Cf}]/u)
    assert.doesNotMatch(text, controls)
    assert.doesNotMatch(text, /[\r\u0085\u2028\u2029\uFFFD]/u)
    assert.equal(Buffer.from(text, 'utf8').toString('utf8'), text)
    assert.ok(Buffer.byteLength(lines[0]) <= 160)
  }
}

await test('general approval uses the first command line and three localized lines', () => {
  for (const lineBreak of ['\r\n', '\n', '\r', '\u0085', '\u2028', '\u2029']) {
    const text = commandText(`printf hello${lineBreak}next command`)
    checkText(text)
    assert.equal(text.zh, '$ printf hello\n确认执行\nworkspace-write · 需确认')
    assert.equal(text.en, '$ printf hello\nApprove command\nworkspace-write · Confirmation required')
  }
})

await test('script-only escalation shows its path and a single-line escaped justification', () => {
  const text = formatApprovalText({ kind: 'sandbox-escalation', scriptPath: 'scripts/run\u202e.sh',
    mode: 'read-only', targetMode: 'danger-full-access', justification: '\uFEFF Needs\r\n  write\u200b access ' })
  checkText(text)
  assert.deepEqual(text.zh.split('\n'), ['$ bash scripts/run[RLO].sh', '提权 · [BOM] Needs write[ZWSP] access', 'read-only → danger-full-access · 需确认'])
  assert.deepEqual(text.en.split('\n'), ['$ bash scripts/run[RLO].sh', 'Raise permissions · [BOM] Needs write[ZWSP] access', 'read-only → danger-full-access · Confirmation required'])
})

await test('command guard escapes all sixteen controls in the command and both reasons', () => {
  const raw = '\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069'
  const labels = '[ZWSP][ZWNJ][ZWJ][LRM][RLM][WJ][BOM][LRE][RLE][PDF][LRO][RLO][LRI][RLI][FSI][PDI]'
  const text = formatApprovalText({ kind: 'command-guard', mode: 'workspace-write', command: `echo ${raw}`,
    reasons: { en: `Modify a sensitive path\n/ Publish ${raw}`, zh: `写入敏感路径\r\n/ 发布 ${raw}` } })
  checkText(text)
  assert.deepEqual(text.zh.split('\n'), [`$ echo ${labels}`, `写入敏感路径 / 发布 ${labels}`, 'workspace-write · 需确认'])
  assert.deepEqual(text.en.split('\n'), [`$ echo ${labels}`, `Modify a sensitive path / Publish ${labels}`, 'workspace-write · Confirmation required'])
})

await test('other control characters stay visible in the command, script path and reasons', () => {
  const raw = 'a\0\t\x1b\x7f\x9b\u061c\u{e0001}b'
  const visible = 'a\\u0000\\u0009\\u001b\\u007f\\u009b\\u061c\\u{e0001}b'
  const guard = formatApprovalText({ kind: 'command-guard', mode: 'workspace-write', command: raw,
    reasons: { en: raw, zh: raw } })
  const escalation = formatApprovalText({ kind: 'sandbox-escalation', mode: 'read-only',
    targetMode: 'workspace-write', scriptPath: raw, justification: raw })
  for (const text of [guard, escalation]) checkText(text)
  for (const locale of ['en', 'zh']) {
    assert.deepEqual(guard[locale].split('\n').slice(0, 2), [`$ ${visible}`, visible])
    const [command, reason] = escalation[locale].split('\n')
    assert.equal(command, `$ bash ${visible}`)
    assert.ok(reason.endsWith(` · ${visible}`))
  }
})

await test('script path line breaks and blank supplied reasons keep the prompt on three nonempty lines', () => {
  const script = { scriptPath: 'scripts/two\r\nlines.sh', mode: 'workspace-write' }
  const escalation = formatApprovalText({ ...script, kind: 'sandbox-escalation', targetMode: 'danger-full-access', justification: '\n ' })
  const guard = formatApprovalText({ ...script, kind: 'command-guard', reasons: { en: ' ', zh: '\n' } })
  for (const text of [escalation, guard]) {
    checkText(text)
    assert.equal(text.en.split('\n')[0], '$ bash scripts/two\\nlines.sh')
  }
  assert.equal(escalation.en.split('\n')[1], 'Raise permissions')
  assert.equal(guard.zh.split('\n')[1], '确认高危命令')
})

await test('truncation keeps the script path newline escape whole', () => {
  const prefix = 'x'.repeat(149)
  const text = formatApprovalText({ kind: 'approval-required', mode: 'workspace-write',
    scriptPath: `${prefix}\r\nfile.sh` })
  checkText(text)
  assert.equal(text.en.split('\n')[0], `$ bash ${prefix}…`)
})

await test('a full ASCII budget fits and overflow reserves UTF-8 bytes for the ellipsis', () => {
  const exact = commandText('x'.repeat(158))
  const overflow = commandText('x'.repeat(159))
  for (const text of [exact, overflow]) checkText(text)
  assert.equal(exact.en.split('\n')[0], `$ ${'x'.repeat(158)}`)
  assert.equal(overflow.en.split('\n')[0], `$ ${'x'.repeat(155)}…`)
})

await test('UTF-8 truncation preserves whole CJK characters, emoji and escape labels', () => {
  const cjk = '中'.repeat(50)
  for (const [input, expected] of [
    [`${cjk}😀😀`, `${cjk}😀😀`],
    [`${cjk}😀😀x`, `${cjk}😀…`],
    [`${'x'.repeat(154)}中文y`, `${'x'.repeat(154)}…`],
    [`${cjk}\u202eXXXX`, `${cjk}[RLO]…`],
    [`${cjk}X\u202eXXXX`, `${cjk}X…`],
    ['echo \ud800', 'echo \\ud800'],
  ]) {
    const text = commandText(input)
    checkText(text)
    for (const localized of [text.zh, text.en]) assert.equal(localized.split('\n')[0], `$ ${expected}`)
  }
})

report('shells-approval-text')

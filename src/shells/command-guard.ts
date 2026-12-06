import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { basename, guardRules, inspectCommand, operands, sensitivePath, word } from './command-guard-rules.js'
import type { GuardRuleId, RuleContext } from './command-guard-rules.js'
import { MAX_GUARD_BYTES, MAX_GUARD_DEPTH, tokenizeBash } from './command-tokenizer.js'
import type { GuardToken, GuardWord } from './command-tokenizer.js'
import type { ShellExecutionSpec, ShellPolicy } from './types.js'

export interface GuardMatch {
  readonly ruleId: GuardRuleId
  readonly category: (typeof guardRules)[GuardRuleId][0]
  readonly target: string
  readonly reasonKey: GuardRuleId
  readonly reasonZh: string
  readonly reasonEn: string
}
export interface GuardDecision {
  readonly matches: readonly GuardMatch[]
  readonly uncertainty: readonly string[]
}
type UnavailableFile = {
  readonly state: 'missing' | 'unreadable' | 'oversized' | 'not-file' | 'unstable' | 'unsupported'
  readonly realpath?: string
  readonly stamp?: string
}
export type GuardScript = {
  readonly path: string
} & ({ readonly realpath: string; readonly sha256: string } | { readonly unavailable: UnavailableFile })

const MAX_FILE_READS = 12
const MAX_PARENT_LOOKUPS = 16
const MAX_SOURCE_BYTES = MAX_GUARD_BYTES * 2
const MAX_MATCHES = 24
const windowsPath = (cwd: string) => /^[a-z]:[\\/]|^[\\/]{2}[^\\/]/i.test(cwd)
const commandPrefix = (text: string) => /^[A-Za-z_]\w*=/.test(text)
  || ['then', 'do', 'else', 'if', 'elif', 'while', 'until', '!', '{'].includes(text)
const networkPath = (file: string) => /^[\\/]{2}/.test(file)
const hasParentComponent = (file: string) => /(?:^|[\\/])\.\.(?:$|[\\/])/.test(file)
const missingPath = (error: unknown) => error instanceof Error && 'code' in error
  && (error.code === 'ENOENT' || error.code === 'ENOTDIR')

function guardPath(text: string, cwd: string | undefined, preserveParents = false): string | undefined {
  if (!text || text.includes('\0')) return
  if (!cwd) return path.isAbsolute(text) ? preserveParents ? text : path.normalize(text) : undefined
  if (!windowsPath(cwd)) {
    if (!preserveParents) return path.posix.resolve(cwd, text)
    return path.posix.isAbsolute(text) ? text : `${cwd}/${text}`
  }
  const msys = /^\/([a-z])(?:\/|$)/i.exec(text)
  if (msys) {
    const root = msys[1] + ':\\'
    const tail = text.slice(msys[0].length)
    return preserveParents ? root + tail : path.win32.resolve(root, tail)
  }
  // A drive-relative value or a mount without a drive needs runtime context.
  if (/^[a-z]:(?![\\/])|^\/(?!\/)/i.test(text)) return
  if (!preserveParents) return path.win32.resolve(cwd, text)
  if (/^\\(?!\\)/.test(text)) return path.win32.parse(cwd).root + text.slice(1)
  return path.win32.isAbsolute(text) ? text : `${cwd}\\${text}`
}

function inspectFile(file: string): UnavailableFile | { realpath: string; data: Buffer; executable: boolean } {
  if (networkPath(file)) return { state: 'unsupported' }
  let fd: number | undefined
  let realpath: string | undefined
  let info: fs.Stats | undefined
  const unavailable = (state: UnavailableFile['state']): UnavailableFile => ({
    state, ...(realpath === undefined ? {} : { realpath }),
    ...(info === undefined ? {} : { stamp: [info.dev, info.ino, info.size, info.mtimeMs, info.ctimeMs, info.mode].join(':') }),
  })
  try {
    realpath = fs.realpathSync.native(file)
    if (networkPath(realpath)) return unavailable('unsupported')
    info = fs.statSync(realpath)
    if (!info.isFile()) return unavailable('not-file')
    if (info.size > MAX_GUARD_BYTES) return unavailable('oversized')
    fd = fs.openSync(realpath, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0))
    const opened = fs.fstatSync(fd)
    if (!opened.isFile() || opened.size !== info.size || opened.ino !== info.ino || opened.dev !== info.dev) return unavailable('unstable')
    const buffer = Buffer.alloc(opened.size + 1)
    let size = 0
    while (size < buffer.length) {
      const count = fs.readSync(fd, buffer, size, buffer.length - size, size)
      if (!count) break
      size += count
    }
    const after = fs.fstatSync(fd)
    if (size !== opened.size || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs ||
      fs.realpathSync.native(file) !== realpath) return unavailable('unstable')
    return { realpath, data: buffer.subarray(0, size), executable: (opened.mode & 0o111) !== 0 }
  } catch (error) { return unavailable(missingPath(error) ? 'missing' : 'unreadable') }
  finally { if (fd !== undefined) fs.closeSync(fd) }
}

const sha256 = (data: Buffer) => createHash('sha256').update(data).digest('hex')
function readBounded(file: string) {
  const value = inspectFile(file)
  if ('data' in value) return value
}
function scriptSnapshot(path: string, file = inspectFile(path)): GuardScript {
  return 'data' in file ? { path, realpath: file.realpath, sha256: sha256(file.data) } : { path, unavailable: file }
}
function isExecutable(file: ReturnType<typeof readBounded>): boolean {
  const data = file?.data
  return !!file && (file.executable || data?.subarray(0, 2).toString() === '#!' ||
    data?.subarray(0, 2).toString() === 'MZ' || data?.subarray(0, 4).toString('hex') === '7f454c46')
}
const scriptChanged = 'COMMAND_GUARD_INPUT_CHANGED: the script changed after inspection; no command executed.'
export function assertGuardScript(script: GuardScript | undefined): void {
  if (!script) return
  if (JSON.stringify(scriptSnapshot(script.path)) !== JSON.stringify(script)) throw new Error(scriptChanged)
}

function decode(data: Buffer): string | undefined {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(data) } catch { return undefined }
}

export function inspectBashInput(spec: ShellExecutionSpec, standing: ShellPolicy): { decision: GuardDecision; script?: GuardScript } {
  const analyze = (source: string) => classifyBash(source, { cwd: spec.workdir, mode: standing.mode, workspaceRoot: standing.workspaceRoot })
  if (spec.command !== undefined) return { decision: analyze(spec.command) }
  const file = spec.scriptPath && !spec.scriptPath.startsWith('-')
    ? guardPath(spec.scriptPath, spec.workdir, hasParentComponent(spec.scriptPath)) : undefined
  const unavailable = { matches: [], uncertainty: ['script-unreadable-or-over-budget'] }
  if (!file) return { decision: unavailable }
  const inspected = inspectFile(file)
  const script = scriptSnapshot(file, inspected)
  if (!('data' in inspected)) return { script, decision: unavailable }
  const source = decode(inspected.data)
  return { script, decision: source === undefined ? { matches: [], uncertainty: ['script-encoding'] } : analyze(source) }
}

export function formatGuardApprovalReason(decision: GuardDecision) {
  const unique = (key: 'reasonEn' | 'reasonZh') => [...new Set(decision.matches.map(match => match[key]))].join(' / ')
  const en = unique('reasonEn')
  return { reason: en, displayReason: { en, zh: unique('reasonZh') } }
}

export function classifyBash(source: string, { cwd, mode, workspaceRoot, realpath = fs.realpathSync.native }: {
  cwd?: string; mode: ShellPolicy['mode']; workspaceRoot?: string; realpath?: (file: string) => string
}): GuardDecision {
  const matches = new Map<string, GuardMatch>()
  const uncertainty = new Set<string>()
  const unknown = (code: string) => { uncertainty.add(code) }
  const checkWrites = mode !== 'danger-full-access'
  const budget = { tokens: 0, bytes: 0 }
  const files = new Map<string, ReturnType<typeof readBounded>>()
  const load = (file: string) => {
    if (files.has(file)) return files.get(file)
    if (files.size >= MAX_FILE_READS) { unknown('file-inspection-budget'); return }
    const value = readBounded(file)
    files.set(file, value)
    return value
  }
  const lifecycle = new Map<string, Set<string>>()
  const windows = !!cwd && windowsPath(cwd)
  const paths = windows ? path.win32 : path.posix
  const pathKey = (value: string) => windows ? value.toLowerCase() : value
  const physicalPaths = new Map<string, { path: string } | 'missing' | 'unavailable'>()
  function physicalTarget(file: string): string | undefined {
    if (networkPath(file)) return
    const flavor = windowsPath(file) ? path.win32 : path.posix
    const suffix: string[] = []
    let candidate = file
    for (let count = 0; count < MAX_PARENT_LOOKUPS; count++) {
      let result = physicalPaths.get(candidate)
      if (!result) {
        try {
          const resolved = realpath(candidate)
          result = networkPath(resolved) ? 'unavailable' : { path: resolved }
        } catch (error) { result = missingPath(error) ? 'missing' : 'unavailable' }
        physicalPaths.set(candidate, result)
      }
      if (result === 'unavailable') return
      if (result !== 'missing') {
        if (!suffix.length) return result.path
        try {
          if (fs.statSync(result.path, { throwIfNoEntry: false })?.isDirectory()) {
            return (windowsPath(result.path) ? path.win32 : path.posix).join(result.path, ...suffix)
          }
        } catch { /* Parent could not be resolved to a directory. */ }
        return
      }
      const parent = flavor.dirname(candidate)
      if (parent === candidate) return
      suffix.unshift(flavor.basename(candidate))
      candidate = parent
    }
    unknown('write-path-parent-budget')
  }
  const lifecycleTargets = (base: string) => {
    const manifest = paths.join(base, 'package.json')
    const cached = lifecycle.get(manifest)
    if (cached) return cached
    const targets = new Set<string>()
    lifecycle.set(manifest, targets)
    const file = load(manifest)
    const json = file && decode(file.data)
    if (json === undefined) return targets
    try {
      const scripts: unknown = JSON.parse(json)?.scripts
      if (!scripts || typeof scripts !== 'object') return targets
      for (const name of ['postinstall', 'prepare'] as const) {
        const value = (scripts as Record<string, unknown>)[name]
        if (typeof value !== 'string' || value.length > 4096) continue
        const { tokens } = tokenizeBash(value, 0, budget)
        if (tokens.some(token => token.kind === 'operator')) continue
        const [launcher, operand] = tokens as GuardWord[]
        if (!launcher?.literal) continue
        const target = ['node', 'bash', 'sh', 'pwsh', 'python', 'python3'].includes(launcher.text) ? operand : launcher
        if (!target?.literal || !/^(?:\.\.?[\\/]|[\w.-]+[\\/]|[^-][^\\/]*\.[a-z]+$)/i.test(target.text)) continue
        const full = guardPath(target.text, base)
        if (full) targets.add(pathKey(full))
      }
    } catch { unknown('lifecycle-manifest') }
    return targets
  }
  const hit = (ruleId: GuardRuleId, target: string) => {
    if (matches.size >= MAX_MATCHES) { unknown('match-budget'); return }
    const [category, reasonZh, reasonEn] = guardRules[ruleId]
    matches.set(`${ruleId}\0${target}`, { ruleId, category, target, reasonKey: ruleId, reasonZh, reasonEn })
  }

  function context(directory: string | undefined): RuleContext {
    const resolve = (target: GuardWord, base?: string) => {
      const resolved = target.literal ? guardPath(target.text, base ?? directory) : undefined
      if (!resolved) unknown('dynamic-path')
      return resolved
    }
    return {
      checkWrites, hit, unknown, enter: resolve,
      directory(target) {
        const file = target.literal && guardPath(target.text, directory)
        if (!file || /^[\\/]{2}/.test(file)) return
        try { if (fs.statSync(file, { throwIfNoEntry: false })?.isDirectory()) return file } catch { /* Ambiguous directory. */ }
      },
      executable(target) {
        const file = target.literal && guardPath(target.text, directory)
        return !!file && isExecutable(load(file))
      },
      read(target, base) {
        const file = resolve(target, base)
        const data = file && load(file)
        return data ? decode(data.data) : undefined
      },
      write(target, { base, executable = false, rule = 'write.path' } = {}) {
        if (!checkWrites) return
        const full = resolve(target, base)
        if (!full) {
          if (!directory && !base && target.literal && sensitivePath(paths.normalize(target.text), executable, windows)) hit(rule, target.text)
          return
        }
        if (sensitivePath(full, executable, windows)) { hit(rule, full); return }
        // A parent component after a link must be interpreted by the filesystem.
        const unresolved = hasParentComponent(target.text)
          ? guardPath(target.text, base ?? directory, true) : full
        const physical = unresolved && physicalTarget(unresolved)
        for (const candidate of new Set([full, physical ?? full])) {
          if (sensitivePath(candidate, executable, windowsPath(candidate)) ||
            /(?:^|[\\/])bin[\\/]/i.test(candidate) && isExecutable(load(candidate))) {
            hit(rule, candidate)
            return
          }
          const parent = (windowsPath(candidate) ? path.win32 : paths).dirname(candidate)
          const roots = new Set([base ?? directory, parent, workspaceRoot])
          if ([...roots].some(root => root && lifecycleTargets(root).has(pathKey(candidate)))) {
            hit('write.lifecycle', candidate)
            return
          }
        }
      },
    }
  }

  function inspect(words: GuardWord[], directory: string | undefined, depth: number) {
    const ctx = context(directory)
    if (!words.length) return
    if (depth > MAX_GUARD_DEPTH) { unknown('nesting-budget'); return }
    const head = words.shift()!
    if (!head.literal) { unknown('dynamic-command'); return }
    const name = basename(head.text).replace(/\.exe$/i, '')
    if (name === 'sh' || name === 'bash') {
      const option = words.findIndex(arg => arg.literal && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg.text))
      if (option < 0) { if (words.length) unknown('shell-script-argument'); return }
      const arg = words[option + 1]
      if (arg?.literal) analyze(arg.text, directory, depth + 1)
      else unknown('dynamic-shell-command')
    } else if (name === 'eval') {
      if (words.every(arg => arg.literal)) analyze(words.map(arg => arg.text).join(' '), directory, depth + 1)
      else unknown('dynamic-eval')
    } else if (name === 'xargs') {
      const { positional, values } = operands(words, ['-I', '-i', '--replace', '-n', '--max-args', '-L', '--max-lines',
        '-P', '--max-procs', '-s', '--max-chars', '-a', '--arg-file', '-d', '--delimiter', '-E', '--eof'], true)
      const marker = values.get('-I') ?? values.get('-i') ?? values.get('--replace')
      const nested = positional.map(arg => marker?.text && arg.text.includes(marker.text) ? { ...arg, literal: false } : arg)
      unknown('xargs-input')
      // Without replacement, xargs appends input operands so cp/mv's final operand is unknown.
      if (!marker && /^(?:cp|mv|install)$/.test(basename(nested[0]?.text ?? ''))
        && !nested.some(arg => /^-t|^--target-directory(?:=|$)/.test(arg.text))) return
      inspect(nested, directory, depth + 1)
    } else if (['command', 'exec', 'env', 'nohup', 'time'].includes(name)) {
      const { flags, positional, values } = operands(words, name === 'env' ? ['-u', '--unset', '-C', '--chdir'] : [], true)
      if (name === 'command' && (flags.has('-v') || flags.has('-V'))) return
      const chdir = values.get('-C') ?? values.get('--chdir')
      while (positional[0] && /^[A-Za-z_]\w*=/.test(positional[0].text)) positional.shift()
      inspect(positional, chdir ? ctx.enter(chdir) : directory, depth + 1)
    } else inspectCommand(windows ? name.toLowerCase() : name, words, ctx)
  }

  function segments(tokens: GuardToken[], startingDirectory: string | undefined, depth: number) {
    let directory = startingDirectory
    const directories: (string | undefined)[] = []
    let start = 0
    let conditionalStart = -1
    let conditionalEnd = -1
    let commandHead = true
    for (let end = 0; end <= tokens.length; end++) {
      const token = tokens[end]
      if (token?.kind === 'word') {
        if (conditionalStart !== -1 && conditionalEnd === -1 && token.conditional === 'close') conditionalEnd = end
        else if (commandHead && !commandPrefix(token.text)) {
          commandHead = false
          if (token.conditional === 'open') conditionalStart = end
        }
      }
      const conditional = conditionalStart !== -1 && conditionalEnd === -1
      if (token && (conditional || token.kind !== 'operator' || !/^(?:&&|\|\||[;|&()\n])$/.test(token.text))) continue
      const words: GuardWord[] = []
      const redirects: GuardWord[] = []
      for (let index = start; index < end; index++) {
        const current = tokens[index]
        if (current.kind === 'word') for (const part of current.substitutions ?? []) segments(part, directory, depth + 1)
      }
      for (let index = start; index < end; index++) {
        if (conditionalStart !== -1 && index >= conditionalStart && (conditionalEnd === -1 || index <= conditionalEnd)) continue
        const current = tokens[index]
        if (current.kind === 'word') words.push(current)
        else {
          const destination = tokens[index + 1]
          if (destination?.kind !== 'word' || index + 1 >= end) { unknown('redirection-target'); continue }
          if (/^(?:\d*(?:>|>>|>\||<>)|&>>?)$/.test(current.text)) redirects.push(destination)
          index++
        }
      }
      start = end + 1
      conditionalStart = conditionalEnd = -1
      commandHead = true
      while (words[0] && commandPrefix(words[0].text)) words.shift()
      const ctx = context(directory)
      for (const redirect of redirects) ctx.write(redirect)
      if (words[0]?.literal && words[0].text === 'cd') {
        const [target] = operands(words.slice(1)).positional
        if (!target || target.text === '-' || !target.literal) { directory = undefined; unknown('dynamic-cwd') }
        else if (token?.text === '&&') directory = ctx.enter(target)
        else if (token && !['|', '&'].includes(token.text)) {
          const next = ctx.enter(target)
          if (next !== directory) { directory = ctx.directory(target); if (!directory) unknown('conditional-cwd') }
        }
      } else inspect(words, directory, depth)
      if (token?.text === '(') directories.push(directory)
      if (token?.text === ')') directory = directories.length ? directories.pop() : undefined
      if (token?.text === '||') { directory = undefined; unknown('conditional-cwd') }
    }
  }

  function analyze(text: string, directory: string | undefined, depth: number) {
    if (depth > MAX_GUARD_DEPTH) { unknown('nesting-budget'); return }
    const size = Buffer.byteLength(text)
    if (size > MAX_GUARD_BYTES || budget.bytes + size > MAX_SOURCE_BYTES) { unknown('input-budget'); return }
    budget.bytes += size
    const result = tokenizeBash(text, depth, budget)
    for (const code of result.uncertainty) unknown(code)
    segments(result.tokens, directory, depth)
  }

  analyze(source, cwd, 0)
  return { matches: [...matches.values()], uncertainty: [...uncertainty] }
}

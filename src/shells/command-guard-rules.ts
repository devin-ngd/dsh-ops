import type { GuardWord } from './command-tokenizer.js'

export const guardRules = {
  'write.path': ['sensitive-write', '写入敏感路径', 'Modify a sensitive path'],
  'write.lifecycle': ['sensitive-write', '修改安装或准备阶段的执行入口', 'Modify an install or prepare entry point'],
  'write.git-config': ['sensitive-write', '修改本地 Git 配置', 'Modify local Git configuration'],
  'write.patch': ['sensitive-write', '应用补丁并写入敏感路径', 'Apply a patch to a sensitive path'],
  'write.archive': ['sensitive-write', '解包并写入敏感路径', 'Extract an archive to a sensitive path'],
  'remote.git': ['remote-release', '强制更新或删除远端 Git 引用', 'Force-update or delete a remote Git ref'],
  'remote.package': ['remote-release', '向包仓库发布制品', 'Publish an artifact to a package registry'],
  'remote.release': ['remote-release', '创建或删除远端发行版', 'Create or delete a remote release'],
  'remote.image': ['remote-release', '向远端仓库推送容器镜像', 'Push a container image to a remote registry'],
} as const

export type GuardRuleId = keyof typeof guardRules
export type WriteRule = `write.${string}` & GuardRuleId
export type RemoteRule = `remote.${string}` & GuardRuleId

export interface RuleContext {
  checkWrites: boolean
  write(target: GuardWord, options?: { base?: string; executable?: boolean; rule?: WriteRule }): void
  enter(path: GuardWord, base?: string): string | undefined
  directory(path: GuardWord): string | undefined
  executable(path: GuardWord): boolean
  read(path: GuardWord, base?: string): string | undefined
  hit(rule: GuardRuleId, target: string): void
  unknown(code: string): void
}

export const word = (text: string): GuardWord => ({ kind: 'word', text, literal: true })
export const basename = (text: string) => text.split(/[\\/]/).at(-1) ?? ''

export function sensitivePath(target: string, executable: boolean, windows: boolean): boolean {
  const name = windows ? target.toLowerCase() : target
  const key = name.replaceAll('\\', '/').replace(/\/$/, '')
  const base = basename(key)
  return /(?:^|\/)\.git\/(?:hooks(?:\/|$)|config(?:\.worktree)?$)/.test(key)
    || /(?:^|\/)(?:\.github\/workflows|node_modules\/\.bin)(?:\/|$)/.test(key)
    || /^(?:package\.json|\.npmrc|\.yarnrc.*|\.env.*)$/.test(base)
    || /\.(?:sh|ps1|cmd|bat)$/i.test(base)
    || /(?:^|\/)scripts\/(?:postinstall|prepare)\.[^/]+$/.test(key)
    || /(?:^|\/)bin\//.test(key) && (executable || /\.(?:exe|com|dll|msi|bash|zsh|py|js|mjs|cjs|rb|pl)$/i.test(base))
}

/** Parse only options whose argument positions matter to these command rules. */
export function operands(args: readonly GuardWord[], valueOptions: readonly string[] = [], stopAtOperand = false, shortValueCluster?: RegExp) {
  const flags = new Set<string>()
  const options: (GuardWord & { key: string; value?: GuardWord })[] = []
  const values = new Map<string, GuardWord>()
  const positional: GuardWord[] = []
  for (let index = 0; index < args.length; index++) {
    let arg = args[index]
    if (arg.literal && arg.text === '--') { positional.push(...args.slice(index + 1)); break }
    if (!arg.text.startsWith('-') || arg.text === '-') {
      if (stopAtOperand) { positional.push(...args.slice(index)); break }
      positional.push(arg)
      continue
    }
    const cluster = arg.literal && shortValueCluster?.exec(arg.text)
    if (cluster) {
      flags.add(cluster[1])
      options.push({ ...word(cluster[1]), key: cluster[1] })
      arg = word(`-${cluster[2]}${cluster[3]}`)
    }
    const equals = arg.text.indexOf('=')
    const key = equals < 0 ? arg.text : arg.text.slice(0, equals)
    const attached = equals < 0 && /^-[^-].+/.test(key) && valueOptions.includes(key.slice(0, 2))
    const option = attached ? key.slice(0, 2) : key
    if (arg.literal || equals >= 0 && /^--[a-z][a-z-]*$/.test(option)) flags.add(option)
    let value: GuardWord | undefined
    if (valueOptions.includes(option)) {
      value = attached ? { ...arg, text: arg.text.slice(2) }
        : equals >= 0 ? { ...arg, text: arg.text.slice(equals + 1) } : args[++index]
      if (value) values.set(option, value)
    }
    options.push({ ...arg, key: option, value })
  }
  return { flags, options, values, positional }
}

function hasShort(flags: Set<string>, short: string): boolean {
  return [...flags].some(flag => /^-[a-zA-Z]+$/.test(flag) && flag.includes(short, 1))
}

function isDryRun(options: readonly (GuardWord & { key: string })[], git = false): boolean {
  let enabled = false
  for (const option of options) {
    const { text, key, literal } = option
    if (git && literal && key === text && /^-[a-zA-Z46]+$/.test(text) && text.includes('n', 1)) enabled = true
    else if (text === '--dry-run') enabled = literal
    else if (text === '--no-dry-run' || text.startsWith('--no-dry-run=')) enabled = false
    else if (text.startsWith('--dry-run=')) enabled = !git && literal && /^--dry-run=(?:true|1)$/.test(text)
  }
  return enabled
}

function gitCommand(args: GuardWord[], ctx: RuleContext) {
  let base: string | undefined
  let alternate = false
  while (args[0]?.text.startsWith('-')) {
    const option = args.shift()!
    if (option.text === '--') break
    if (option.text === '-C' || option.text === '-c') {
      const value = args.shift()
      if (option.text === '-C') {
        const next = value && ctx.enter(value, base)
        if (!next) alternate = true
        else base = next
      }
    } else if (/^--(?:git-dir|work-tree|config-env)(?:=|$)/.test(option.text)) {
      if (!option.text.includes('=')) args.shift()
      if (/^--(?:git-dir|work-tree)/.test(option.text)) alternate = true
    }
  }
  const sub = args.shift()
  if (!sub?.literal) { ctx.unknown('dynamic-git-subcommand'); return }
  if (sub.text === 'push') {
    const { flags, options, values, positional } = operands(args, ['--repo', '--receive-pack', '--exec', '--push-option', '-o'],
      false, /^(-[dfnquv46]+)(o)(.*)$/)
    if (isDryRun(options, true)) return
    if (hasShort(flags, 'f') || hasShort(flags, 'd') ||
      ['--force', '--force-with-lease', '--delete', '--mirror', '--prune'].some(flag => flags.has(flag)) ||
      positional.some(arg => arg.literal && /^[:+].+/.test(arg.text))) {
      const refs = values.has('--repo') ? positional : positional.slice(1)
      const ref = refs.find(arg => arg.literal && /^[:+\w][\w.:+/-]*$/.test(arg.text))
      ctx.hit('remote.git', ref?.text ?? 'git push')
    }
    else if (positional.some(arg => !arg.literal)) ctx.unknown('dynamic-git-ref')
  } else if (ctx.checkWrites && sub.text === 'config') {
    const { options, positional } = operands(args, ['--file', '-f', '--blob', '--type', '-t', '--default', '--comment'])
    const flags = new Set<string>()
    let file: GuardWord | undefined
    for (const option of options) {
      const key = option.key === '-f' ? '--file' : option.key === '-l' ? '--list' : option.key === '-e' ? '--edit' : option.key
      if (key.startsWith('--no-')) {
        flags.delete('--' + key.slice(5))
        if (key === '--no-file') file = undefined
      } else {
        flags.add(key)
        if (key === '--file') file = option.value
      }
    }
    const operation = positional[0]?.text
    const explicitRead = [...flags].some(flag => /^--(?:get(?:-|$)|list$|help$)|^-[lh]$/.test(flag))
      || ['get', 'list'].includes(operation)
    const explicitWrite = ['set', 'unset', 'rename-section', 'remove-section'].includes(operation)
      || ['--add', '--replace-all', '--unset', '--unset-all', '--rename-section', '--remove-section', '--edit', '-e'].some(flag => flags.has(flag))
    if (!explicitRead && (explicitWrite || positional.length >= 2)) {
      if (file) ctx.write(file, { base, rule: 'write.git-config' })
      else if (!['--file', '--system', '--global', '--blob'].some(flag => flags.has(flag))) {
        ctx.hit('write.git-config', flags.has('--worktree') ? '.git/config.worktree' : '.git/config')
      }
    }
  } else if (ctx.checkWrites && sub.text === 'apply') {
    if (alternate) { ctx.unknown('git-patch-directory'); return }
    inspectPatch(args, ctx, base)
  }
}

function inspectPatch(args: GuardWord[], ctx: RuleContext, base?: string) {
  const { flags, values, positional } = operands(args, ['-p', '--directory', '--include', '--exclude', '-C', '--whitespace'])
  if (!flags.has('--apply') && ['--check', '--stat', '--numstat', '--summary'].some(flag => flags.has(flag))) return
  if (flags.has('--check')) return
  if (values.has('--include') || values.has('--exclude')) { ctx.unknown('git-patch-filter'); return }
  const strip = values.get('-p') ?? word('1')
  const directory = values.get('--directory')
  if (!strip.literal || !/^\d{1,2}$/.test(strip.text)) { ctx.unknown('git-patch-options'); return }
  const root = directory ? ctx.enter(directory, base) : base
  if (directory && !root) return
  if (!positional.length) ctx.unknown('git-patch-input')
  for (const file of positional) {
    const patch = ctx.read(file, base)
    if (patch === undefined) { ctx.unknown('git-patch-input'); continue }
    let found = false
    let inHunk = false
    for (const line of patch.split('\n')) {
      const gitHeader = /^diff --git (\S+) (\S+)\r?$/.exec(line)
      if (line.startsWith('diff --git ')) inHunk = false
      if (line.startsWith('@@')) inHunk = true
      if (inHunk) continue
      const header = /^(?:---|\+\+\+) (.+)$/.exec(line)?.[1]
      const names = gitHeader ? gitHeader.slice(1) : header === undefined ? [] : [header.split('\t')[0].trimEnd()]
      for (const name of names) {
        if (name === '/dev/null') continue
        if (name.startsWith('"')) { ctx.unknown('git-patch-quoted-path'); continue }
        found = true
        const target = name.split('/').slice(Number(strip.text)).join('/')
        if (target) ctx.write(word(target), { base: root, rule: 'write.patch' })
      }
    }
    if (!found) ctx.unknown('git-patch-header')
  }
}

function tarCommand(args: GuardWord[], ctx: RuleContext) {
  if (/^[ctx][a-zA-Z]*$/.test(args[0]?.text ?? '') && args[0].literal) args[0] = word('-' + args[0].text)
  // Split the common x[vz]f cluster so the archive argument is not a member.
  args = args.flatMap(arg => arg.literal && /^-[A-Za-z]+f$/.test(arg.text) ? [word(arg.text.slice(0, -1)), word('-f')] : [arg])
  const { flags, values, positional } = operands(args, ['-f', '--file', '-C', '--directory', '--strip-components', '--transform', '-s', '-T', '--files-from', '--to-command'])
  if ((!flags.has('--extract') && !flags.has('--get') && !hasShort(flags, 'x'))
    || flags.has('--to-stdout') || hasShort(flags, 'O')) return
  const directory = values.get('--directory') ?? values.get('-C')
  const base = directory && ctx.enter(directory)
  if (directory && !base) return
  if (directory) ctx.write(directory, { rule: 'write.archive' })
  if (['--transform', '-s', '-T', '--files-from', '--to-command'].some(flag => values.has(flag))
    || args.filter(arg => /^-C|^--directory(?:=|$)/.test(arg.text)).length > 1) {
    ctx.unknown('tar-extraction-options')
    return
  }
  const strip = values.get('--strip-components')
  if (strip && (!strip.literal || !/^\d{1,2}$/.test(strip.text))) { ctx.unknown('tar-extraction-options'); return }
  if (!positional.length) ctx.unknown('tar-archive-members')
  for (const member of positional) {
    const target = strip ? { ...member, text: member.text.split('/').slice(Number(strip.text)).join('/') } : member
    if (target.text) ctx.write(target, { base, rule: 'write.archive' })
  }
}

const packageOptions: Record<string, string[]> = {
  npm: ['--prefix', '--workspace', '-w', '--registry', '--userconfig', '--cache', '--tag', '--otp', '--access', '-C'],
  pnpm: ['--dir', '-C', '--filter', '--filter-prod', '--registry', '--tag', '--otp', '--access'],
  yarn: ['--cwd', '--use-yarnrc', '--registry', '--tag', '--access', '--otp', '--new-version'],
  bun: ['--cwd', '--config', '-c', '--registry', '--tag', '--access', '--otp'],
  cargo: ['--manifest-path', '--registry', '--package', '-p', '--token', '--config', '-Z'],
}

function cliCommand(name: string, args: GuardWord[], ctx: RuleContext) {
  const { options, positional } = operands(args, packageOptions[name] ??
    (name === 'gh' ? ['--repo', '-R', '--title', '-t', '--notes', '-n', '--notes-file', '-F', '--target'] :
      name === 'docker' ? ['--context', '-c', '--host', '-H', '--config', '--platform'] : ['--repository', '-r', '--repository-url']))
  const first = positional[0]
  const second = positional[1]
  if (first && !first.literal) { ctx.unknown('dynamic-cli-subcommand'); return }
  const dryRun = isDryRun(options)
  const publish = name === 'npm' ? ['pub', 'publ', 'publi', 'publis', 'publish'].includes(first?.text ?? '')
    : first?.text === 'publish' || name === 'yarn' && first?.text === 'npm' && second?.literal && second.text === 'publish'
  if (packageOptions[name] && !dryRun && publish) ctx.hit('remote.package', name + ' publish')
  if (name === 'npm' && ctx.checkWrites && first?.text === 'pkg' && second?.literal
    && ['set', 'delete', 'fix'].includes(second.text)) {
    ctx.hit('write.path', 'package.json')
  }
  if (name === 'twine' && first?.text === 'upload') ctx.hit('remote.package', 'twine upload')
  if (name === 'gh' && first?.text === 'release' && second?.literal && ['create', 'delete'].includes(second.text)) {
    ctx.hit('remote.release', `gh release ${second.text}`)
  }
  if (name === 'docker' && first?.text === 'push') {
    if (!second?.literal) { ctx.unknown('docker-image-target'); return }
    const image = second.text
    const host = image.includes('/') ? image.slice(0, image.indexOf('/')) : ''
    if (!/^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(host)) {
      ctx.hit('remote.image', /^[\w.:[\]/-]+(?:@sha256:[a-f0-9]+)?$/i.test(image) ? image : 'docker push')
    }
  }
}

export function inspectCommand(name: string, args: GuardWord[], ctx: RuleContext) {
  if (name === 'git') { gitCommand(args, ctx); return }
  if (Object.hasOwn(packageOptions, name) || ['twine', 'gh', 'docker'].includes(name)) { cliCommand(name, args, ctx); return }
  if (!ctx.checkWrites) return
  if (name === 'tar') { tarCommand(args, ctx); return }
  if (['cp', 'mv', 'install'].includes(name)) {
    const { flags, values, positional } = operands(args, ['-t', '--target-directory', '-m', '--mode', '-o', '--owner', '-g', '--group', '-S', '--suffix'])
    const directory = values.get('-t') ?? values.get('--target-directory')
    const target = directory ?? positional.at(-1)
    const sources = directory ? positional : positional.slice(0, -1)
    const mode = values.get('-m') ?? values.get('--mode')
    const executable = name === 'install' && (!mode || mode.literal && (/[+\=][rwxugo]*x/.test(mode.text) || /^[0-7]*[1357][0-7]{0,2}$/.test(mode.text)))
    if (target && (directory || sources.length || name === 'install' && hasShort(flags, 'd'))) {
      const base = directory || target.text.endsWith('/') || sources.length > 1 ? ctx.enter(target)
        : flags.has('-T') || flags.has('--no-target-directory') ? undefined : ctx.directory(target)
      ctx.write(target, { executable: !base && (executable || sources.length === 1 && ctx.executable(sources[0])) })
      for (const source of sources) {
        if (base && source.literal) ctx.write(word(basename(source.text)), { base, executable: executable || ctx.executable(source) })
        if (name === 'mv') ctx.write(source)
      }
    }
  } else if (name === 'tee' || name === 'truncate') {
    const valueOptions = name === 'truncate' ? ['-s', '--size', '-r', '--reference'] : []
    for (const target of operands(args, valueOptions).positional) ctx.write(target)
  } else if (name === 'dd') {
    const target = args.findLast(arg => arg.text.startsWith('of='))
    if (target) ctx.write({ ...target, text: target.text.slice(3) })
  } else if (name === 'sed') {
    const { flags, values, positional } = operands(args, ['-e', '--expression', '-f', '--file'])
    if ([...flags].some(flag => /^-[^-]*i|^--in-place$/.test(flag))) {
      for (const target of positional.slice(values.size ? 0 : 1)) ctx.write(target)
    }
  } else if (name === 'chmod') {
    const [mode, ...targets] = operands(args.filter(arg => !/^-[rwxXugo]+$/.test(arg.text))).positional
    if (mode?.literal && (/[+=][rwxXugo]*[xX]/.test(mode.text) || /^[0-7]*[1357][0-7]{0,2}$/.test(mode.text))) {
      for (const target of targets) ctx.write(target, { executable: true })
    }
  }
}

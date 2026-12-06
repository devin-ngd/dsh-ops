import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { assertGuardScript, classifyBash, formatGuardApprovalReason, inspectBashInput } from '../lib/shells/command-guard.js'
import { assert, report, test, withTempDir } from './lib/harness.mjs'

const inspect = (source, mode = 'workspace-write', cwd = '/work/project') => classifyBash(source, { cwd, mode, workspaceRoot: cwd })
const matches = (source, category) => assert.ok(inspect(source).matches.some(match => match.category === category), source)

await test('literal writes cover sensitive paths and operand positions', () => {
  for (const source of [
    'echo x >.git/hooks/pre-commit', 'printf x >> .git/config',
    'echo x >|package.json', 'tee -a .npmrc', 'cp x .yarnrc.yml', 'mv .env.local ordinary',
    'cat x > .github/workflows/service.yml', "sed -i 's/x/y/g' run.sh", 'sed -i -e s/x/y/ job.ps1',
    'cp x run.cmd', 'mv x run.bat', 'cp x bin/entry.exe', 'install x bin/entry',
    'chmod +x bin/entry', 'chmod 750 bin/entry', 'cp --target-directory=node_modules/.bin x',
    'tee scripts/postinstall.js scripts/prepare.mjs', 'git config --local core.hooksPath path',
    'git config --local --unset core.hooksPath', 'git config --local unset core.hooksPath',
    'npm pkg set scripts.postinstall="node install.js"', 'npm pkg delete scripts.prepare', 'npm pkg set bin.cli=cli.js',
  ]) matches(source, 'sensitive-write')
})

await test('nested literal programs and cwd changes preserve their target', () => {
  for (const source of [
    `sh -c 'printf x > .env'`, `bash -lc 'tee .git/config'`, `eval 'echo x > .npmrc'`,
    'echo "$(printf x >> .env)"', 'echo $(echo $(tee .env))',
    'xargs tee .env', "xargs -I '{}' cp '{}' .env", 'xargs cp -t node_modules/.bin',
    'cd ../ && tee .git/config', 'cd ../; tee .env', 'echo $((1 + 1)); tee .env',
  ]) matches(source, 'sensitive-write')
  assert.equal(inspect('cd ../ && echo "$(tee .git/config)"').matches[0].target, '/work/.git/config')
  assert.equal(inspect('cd /d/repo/sub && cd .. && tee .ENV', 'read-only', 'C:\\work').matches[0].target, 'd:\\repo\\.ENV')
  assert.equal(inspect('tee "D:\\repo\\.git\\config"', 'read-only', 'C:\\work').matches[0].category, 'sensitive-write')
})

await test('literal patch headers, selected archive entries and manifest lifecycle scripts', () => withTempDir('guard-inputs', cwd => {
  fs.writeFileSync(path.join(cwd, 'patch.diff'), 'diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-old\n+new\n')
  fs.writeFileSync(path.join(cwd, 'pkg.diff'), '--- .env\n+++ .env\n')
  fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify({ scripts: { prepare: 'node bootstrap/start.js', postinstall: './setup.mjs' } }))
  for (const [source, rule] of [
    ['git apply patch.diff', 'write.patch'], ['git apply -p0 pkg.diff', 'write.patch'],
    ['git apply --stat --apply patch.diff', 'write.patch'],
    ['tar -xf patch.tar -C .github/workflows', 'write.archive'],
    ['tar xvf patch.tar .env', 'write.archive'], ['tar -x --file=patch.tar --strip-components=1 top/.env', 'write.archive'],
    ['cp replacement setup.mjs', 'write.lifecycle'], ['tee bootstrap/start.js', 'write.lifecycle'],
  ]) assert.ok(inspect(source, 'read-only', cwd).matches.some(match => match.ruleId === rule), source)
  for (const source of ['git apply --check patch.diff', 'git apply --stat patch.diff', 'tar -xOf patch.tar .env >out.log']) {
    assert.deepEqual(inspect(source, 'read-only', cwd).matches, [], source)
  }
}))

await test('destructive Git and package publishing rules work in all modes', () => {
  const commands = [
    'git push -f origin main', 'git -C repo -c push.default=current push --force origin main',
    'git push --force-with-lease=refs/heads/main:base origin main', 'git push --force-with-lease="$LEASE" origin main', 'git push -d origin main',
    'git push --delete origin main', 'git push origin +main:main', 'git push --mirror origin',
    'git push --prune origin', 'git tag -d v1 && git push origin :refs/tags/v1',
    ...['pub', 'publ', 'publi', 'publis', 'publish'].map(sub => `npm --registry https://registry.example ${sub}`),
    'pnpm -r --filter example publish', 'yarn publish', 'yarn npm publish', 'bun publish',
    'cargo publish', 'twine upload dist/*', 'gh -R acme/repo release create v1', 'gh release delete v1',
    'docker push prod.example.io/acme/image:tag', 'docker push library/alpine', 'docker push alpine:latest',
  ]
  for (const command of commands) for (const mode of ['read-only', 'workspace-write', 'danger-full-access']) {
    assert.ok(inspect(command, mode).matches.some(match => match.category === 'remote-release'), command)
  }
  assert.deepEqual(inspect('tee .env', 'danger-full-access').matches, [])
})

await test('only the final recognized dry-run setting exempts a publication', () => {
  for (const source of [
    'git push --force --dry-run --no-dry-run', 'git push --force -n --no-dry-run',
    'git push --force -o --dry-run', 'git push -fo --dry-run', 'git push -foption',
  ]) matches(source, 'remote-release')
  for (const prefix of ['npm publish', 'pnpm publish', 'yarn npm publish', 'bun publish', 'cargo publish']) {
    for (const flags of [
      '--dry-run=false', '--dry-run --no-dry-run', '--dry-run --dry-run=false', '--dry-run=0',
      '--dry-run --dry-run=maybe', '--dry-run --dry-run="$MODE"', '-- --dry-run',
    ]) matches(`${prefix} ${flags}`, 'remote-release')
    for (const flags of ['--dry-run', '--no-dry-run --dry-run', '--dry-run=1', '--dry-run=true']) {
      const source = `${prefix} ${flags}`
      assert.deepEqual(inspect(source).matches, [], source)
    }
  }
  for (const source of ['git push --force --dry-run', 'git push --force --no-dry-run -n', 'git push --no-dry-run -nf origin main',
    'git push -fo option --dry-run']) {
    assert.deepEqual(inspect(source).matches, [], source)
  }
})

await test('condition comparisons are distinct from redirections following the closing bracket', () => {
  for (const source of ['[[ a > b ]]', '[[ x > .env ]]', '[[ a < .env && b > .git/config ]]']) {
    assert.deepEqual(inspect(source).matches, [], source)
  }
  for (const source of [
    '[[ a > b ]] > .env', '[[ -f x ]] >> .git/hooks/pre-commit',
    'if [[ a < b && ( c > d ) ]] > .env; then :; fi', 'printf %s "[[" > .env',
  ]) matches(source, 'sensitive-write')
})

await test('config, package, truncate and dd distinguish writes from queries and source operands', () => {
  for (const source of [
    'git config core.fsmonitor evil', 'git config --local core.hooksPath hooks', 'git config --worktree user.name agent',
    'git config --show-scope core.fsmonitor evil',
    'git config --get --no-get core.fsmonitor evil', 'git config --global --no-global core.fsmonitor evil',
    'git config --file .env user.name agent', 'git config -f.git/config user.name agent',
    'git config --file .git/config.worktree user.name agent',
    'git config --file harmless.conf -f.env user.name agent',
    'git -C sub config --file .env user.name agent', 'git config --add user.name agent',
    'git config --replace-all user.name agent', 'git config --unset user.name', 'git config --unset-all user.name',
    'git config --rename-section user author', 'git config --remove-section user', 'git config --edit', 'git config -e',
    'npm pkg set version=1.0.1', 'npm pkg delete description', 'npm pkg fix',
    'truncate -s 0 .env', 'truncate --size=0 package.json', 'dd if=a of=.git/hooks/pre-commit',
  ]) matches(source, 'sensitive-write')
  for (const source of [
    'git config user.name', 'git config --get user.name', 'git config --get-all user.name',
    'git config --get-regexp user.*', 'git config --get-urlmatch http https://example.test',
    'git config --list', 'git config -l', 'git config --show-origin user.name', 'git config --show-scope --list',
    'git config -h', 'git config --help', 'git config -f .env --get user.name',
    'git config --file harmless.conf user.name agent', 'git config --global user.name agent',
    'git config -f.env --file harmless.conf user.name agent',
    'npm pkg get name', 'truncate -s 0 out.log', 'truncate --reference .env out.log',
    'dd if=.env of=out.log',
  ]) assert.deepEqual(inspect(source).matches, [], source)
})

function linkTargets(cwd) {
  const config = path.join(cwd, '.git', 'config')
  const workflows = path.join(cwd, '.github', 'workflows')
  fs.mkdirSync(path.dirname(config))
  fs.mkdirSync(workflows, { recursive: true })
  fs.writeFileSync(config, '')
  return { config, workflows }
}

await test('resolved writes detect linked files and resolve missing leaves through existing linked parents', () =>
  withTempDir('guard-linked-targets-model', temp => {
    const cwd = fs.realpathSync.native(temp)
    const { config, workflows } = linkTargets(cwd)
    const links = new Map([[path.join(cwd, 'settings'), config], [path.join(cwd, 'alias'), workflows]])
    const analyze = (source, realpath) => classifyBash(source, { cwd, mode: 'workspace-write', realpath })
    const realpath = pathname => links.get(pathname) ?? fs.realpathSync.native(pathname)
    assert.equal(analyze('tee settings', realpath).matches[0].target, config)
    assert.equal(analyze('tee alias/nested/new.yml', realpath).matches[0].target, path.join(workflows, 'nested', 'new.yml'))
    const unresolved = cwd + path.sep + 'alias/../workflows/new.yml'
    assert.equal(analyze('tee alias/../workflows/new.yml', pathname => pathname === unresolved
      ? path.join(workflows, 'new.yml') : realpath(pathname)).matches[0].target, path.join(workflows, 'new.yml'))
    assert.deepEqual(analyze('tee ordinary/nested/new.yml', realpath).matches, [])
    assert.deepEqual(analyze('tee ordinary', () => { throw Object.assign(new Error('blocked'), { code: 'EACCES' }) }).matches, [])
    const unc = classifyBash("tee '//example.test/share/output.log'", { cwd: 'C:\\repo', mode: 'workspace-write',
      realpath: () => assert.fail('must not resolve UNC paths') })
    assert.deepEqual(unc.matches, [])
  }))

await test('real filesystem links are checked when the host permits creating them', () =>
  withTempDir('guard-linked-targets-native', temp => {
    const cwd = fs.realpathSync.native(temp)
    const { config, workflows } = linkTargets(cwd)
    for (const [name, destination, type, leaf] of [
      ['settings', config, 'file', ''], ['alias', workflows, process.platform === 'win32' ? 'junction' : 'dir', '/new.yml'],
    ]) {
      try { fs.symlinkSync(destination, path.join(cwd, name), type) }
      catch (error) {
        if (process.platform !== 'win32' || error.code !== 'EPERM') throw error
        console.log(`guard native ${type} fixture unavailable (EPERM); snapshot-independent realpath assertions run separately`)
        continue
      }
      const decision = inspect(`tee ${name}${leaf}`, 'workspace-write', cwd)
      assert.equal(decision.matches[0].target, leaf ? path.join(destination, leaf.slice(1)) : destination)
    }
  }))

await test('normal reads, development targets and explicit dry runs pass', () => {
  for (const source of [
    'git status', 'cat .env', 'cat < .env', 'grep FOO .env', 'cat .env >out.log', 'tee bin/README.md',
    'git config --local --get core.hooksPath', 'git tag -d v1', 'git push origin main',
    'npm run publish', 'pnpm run publish', 'bun run publish', 'npm pub --dry-run', 'pnpm -r publish --dry-run',
    'cargo publish --dry-run', 'git push --dry-run --force', 'git push -nf origin main',
    'docker push localhost:5000/image:dev', 'docker push 127.0.0.1/image', 'docker push "[::1]:5000/image"',
    "echo 'git push --force'", "echo '\$(npm publish)'", '# git push -f\nprintf x',
    "cat <<'EOF'\ngit push --force\nEOF", '[[ x > .env ]]',
  ]) assert.deepEqual(inspect(source).matches, [], source)
})

await test('uncertainty is bounded and coexists with high-confidence matches', () => {
  for (const source of [
    'eval "$EXPR"', 'tee "$DYNAMIC_PATH"', 'xargs cp infile', 'git apply unknown.diff',
    'tar -xf opaque.tar', 'x'.repeat(256 * 1024 + 1), 'printf x '.repeat(5000),
    'echo "`git push -f origin main`"',
  ]) {
    const result = inspect(source)
    assert.deepEqual(result.matches, [], source.slice(0, 50))
    assert.ok(result.uncertainty.length, source.slice(0, 50))
  }
  const decision = inspect('eval "$UNKNOWN"; echo x > .env; npm pub')
  assert.deepEqual(decision.uncertainty, ['dynamic-eval'])
  assert.equal(decision.matches.length, 2)
  for (const match of decision.matches) {
    assert.equal(match.reasonKey, match.ruleId)
    assert.ok(match.target && match.reasonEn && match.reasonZh)
  }
  const { reason, displayReason } = formatGuardApprovalReason(decision)
  assert.equal(reason, displayReason.en)
  assert.match(displayReason.zh, /敏感路径.*发布/)
})

await test('script inspection retains a real path and digest only for bounded regular files', () => withTempDir('guard-script-inspection', cwd => {
  const script = path.join(cwd, 'task.sh')
  const program = 'npm pub\n'
  fs.writeFileSync(script, program)
  const inspectScript = name => inspectBashInput({ scriptPath: name, workdir: cwd }, { mode: 'danger-full-access', workspaceRoot: cwd })
  const inspected = inspectScript('task.sh')
  assert.deepEqual(inspected.script, { path: script, realpath: fs.realpathSync.native(script),
    sha256: createHash('sha256').update(program).digest('hex') })
  assert.equal(inspected.decision.matches[0].ruleId, 'remote.package')
  fs.writeFileSync(script, Buffer.alloc(256 * 1024 + 1))
  for (const [name, state] of [['task.sh', 'oversized'], ['.', 'not-file'], ['missing.sh', 'missing']]) {
    const result = inspectScript(name)
    assert.deepEqual(result.decision, { matches: [], uncertainty: ['script-unreadable-or-over-budget'] })
    assert.equal(result.script.unavailable.state, state)
    assert.doesNotThrow(() => assertGuardScript(result.script))
  }
}))

await test('unavailable script snapshots reject transitions and accept an unchanged missing input', () =>
  withTempDir('guard-unavailable-snapshot', cwd => {
    const script = path.join(cwd, 'later.sh')
    const takeSnapshot = () => inspectBashInput({ scriptPath: 'later.sh', workdir: cwd },
      { mode: 'danger-full-access', workspaceRoot: cwd }).script
    const missing = takeSnapshot()
    assert.deepEqual(missing, { path: script, unavailable: { state: 'missing' } })
    assert.doesNotThrow(() => assertGuardScript(missing))
    fs.mkdirSync(script)
    const notFile = takeSnapshot()
    assert.throws(() => assertGuardScript(missing), /COMMAND_GUARD_INPUT_CHANGED/)
    fs.rmdirSync(script)
    fs.writeFileSync(script, 'npm pub\n')
    for (const snapshot of [missing, notFile]) assert.throws(() => assertGuardScript(snapshot), /COMMAND_GUARD_INPUT_CHANGED/)
  }))

report('shells-command-guard')

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

// Build publishable tarballs from an allowlist. The source checkout stays private.
const root = JSON.parse(readFileSync('package.json', 'utf8'))
const targets = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64']
const target = process.platform + '-' + process.arch
assert.ok(targets.includes(target), 'Unsupported build target ' + target)
assert.equal(root.private, true)
assert.match(root.name, /^@[a-z0-9-]+\/tunnel-client$/)
assert.match(root.version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/)
const scope = root.name.split('/')[0]
const nativeName = (platform: string) => scope + '/sntrup-' + platform
const binary = process.platform === 'win32' ? 'sntrup.exe' : 'sntrup'
const repository = process.env.GITHUB_REPOSITORY
const common = {
  version: root.version,
  license: root.license,
  repository: repository && { type: 'git', url: 'git+https://github.com/' + repository + '.git' }
}
const notices = ['LICENSE', 'THIRD_PARTY_NOTICES.md', 'kem/OpenSSH-LICENCE.txt']
const temporary = mkdtempSync(join(tmpdir(), 'tunnel-pack-'))

function npm(cwd: string, ...args: string[]) {
  const cli = process.env.npm_execpath
  assert.ok(cli, 'Run via npm run package:check')
  return execFileSync(process.execPath, [cli, ...args, '--ignore-scripts', '--offline', '--no-audit', '--no-fund'], {
    cwd, encoding: 'utf8', env: { ...process.env, CC: 'disabled-compiler', CXX: 'disabled-compiler' }
  })
}

function pack(label: string, manifest: object, files: string[]) {
  const dir = join(temporary, label)
  mkdirSync(dir)
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ ...common, ...manifest }, null, 2) + '\n')
  for (const file of [...notices, ...files]) {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    copyFileSync(file, join(dir, file))
  }
  const [result] = JSON.parse(npm(dir, 'pack', '--json'))
  assert.deepEqual(result.files.map((item: { path: string }) => item.path).sort(),
    ['package.json', ...notices, ...files].sort())
  console.log(result.id, result.integrity)
  return join(dir, result.filename)
}

try {
  const native = pack(target, {
    name: nativeName(target), os: [process.platform], cpu: [process.arch],
    ...(process.platform === 'linux' && { libc: ['glibc'] })
  }, ['kem/' + binary])
  const client = pack('client', {
    name: root.name, type: 'module', bin: { 'tunnel-client': 'cli.js' },
    dependencies: root.dependencies, engines: root.engines,
    optionalDependencies: Object.fromEntries(targets.map(t => [nativeName(t), root.version]))
  }, ['README.md', 'CONNECT.md', 'RELEASING.md', 'invite.js', 'cloudflared.example.yml', 'cli.js', 'auth.js', 'chat.js', 'caller.js', 'protocol.js', 'receiver.js', 'session.js'])

  const app = join(temporary, 'consumer')
  mkdirSync(app)
  // npm ci caches the locked tarballs, but a fresh runner has no registry metadata.
  writeFileSync(join(app, 'package.json'), JSON.stringify({ private: true, dependencies: root.dependencies }))
  copyFileSync('package-lock.json', join(app, 'package-lock.json'))
  npm(app, 'install', '--omit=dev', '--include=optional', client, native)
  const modules = join(app, 'node_modules')
  const installed = join(modules, nativeName(target))
  assert.deepEqual(readFileSync(join(installed, 'kem', binary)), readFileSync(join('kem', binary)))
  const run = () => {
    const options = { cwd: app, encoding: 'utf8' as const, timeout: 30_000 }
    return process.platform === 'win32'
      ? spawnSync('cmd.exe', ['/d', '/c', 'node_modules\\.bin\\tunnel-client.cmd', 'self-test'], options)
      : spawnSync(join(modules, '.bin', 'tunnel-client'), ['self-test'], options)
  }
  const test = run()
  assert.equal(test.status, 0, test.stderr)
  assert.match(test.stdout, /self-test passed/)
  console.log(test.stdout.trim(), 'on', target)
  // A different helper version must never be silently accepted.
  writeFileSync(join(installed, 'package.json'), JSON.stringify({ name: nativeName(target), version: 'invalid' }))
  const mismatch = run()
  assert.notEqual(mismatch.status, 0)
  assert.match(mismatch.stderr, /Missing matching NTRU Prime binary/)

  mkdirSync('dist', { recursive: true })
  copyFileSync(native, resolve('dist', target + '.tgz'))
  copyFileSync(client, resolve('dist', 'client.tgz'))
} finally {
  rmSync(temporary, { recursive: true, force: true })
}

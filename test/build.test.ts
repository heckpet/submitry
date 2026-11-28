import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { cpSync, existsSync, mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { zipSync } from 'fflate'
import { BuildError, MESSAGE_MISSING_KEY, addressSettings, run } from '../scripts/build.mjs'

const enc = (s: string) => new TextEncoder().encode(s)
const maker = generateKeyPairSync('ed25519')
const attacker = generateKeyPairSync('ed25519')
const derOf = (k: typeof maker) => k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')

function release(signer: typeof maker, files: Record<string, string>, listed: Record<string, string> = files, version = '1.2.3') {
  const manifest = enc(JSON.stringify({ name: 'submitry', version, files: Object.fromEntries(Object.entries(listed).map(([p, c]) => [p, createHash('sha256').update(c).digest('hex')])) }))
  const entries: Record<string, Uint8Array> = { 'MANIFEST.json': manifest, 'MANIFEST.sig': enc(sign(null, manifest, signer.privateKey).toString('base64')) }
  for (const [p, c] of Object.entries(files)) entries[p] = enc(c)
  return zipSync(entries)
}

const GOOD_FILES = {
  'worker.js': 'export default { fetch: () => new Response("real product") }',
  'src/index.ts': '// source tree ships in the release but the stub must not install it',
  'schema/migrations/0001_init.sql': 'CREATE TABLE t (id INTEGER);',
  'worker.config.json': JSON.stringify({ main: 'worker.js', compatibility_date: '2026-10-01', observability: { enabled: true }, vars: { PRODUCT_SLUG: 'submitry' } }),
  'scripts/update.ts': 'should never be written by the stub',
}

let server: ReturnType<typeof Bun.serve>
let base: string
let zipToServe: Uint8Array = release(maker, GOOD_FILES)
let downloadUrlOverride: string | null = null
const seenDeployments: string[] = []

beforeAll(() => {
  server = Bun.serve({
    port: 0,
    fetch(req) {
      const url = new URL(req.url)
      if (url.pathname === '/v1/update/submitry') {
        const key = url.searchParams.get('license_key')
        if (key === 'GOOD-KEY') return Response.json({ version: '1.2.3', download_url: downloadUrlOverride ?? `${base}/dl` })
        if (key === 'UNRELEASED') return new Response('', { status: 404 })
        return new Response('', { status: 401 })
      }
      if (url.pathname === '/dl') {
        seenDeployments.push(url.searchParams.get('deployment') ?? '')
        if (url.searchParams.get('deployment') === 'cf-account:acct-used') return Response.json({ error: 'deployment_limit_reached' }, { status: 403 })
        return new Response(zipToServe)
      }
      return new Response('', { status: 404 })
    },
  })
  base = `http://localhost:${server.port}`
})
afterAll(() => server.stop(true))

function projectRoot() {
  const root = mkdtempSync(join(tmpdir(), 'fg-stub-'))
  const here = join(import.meta.dir, '..')
  cpSync(join(here, 'wrangler.jsonc'), join(root, 'wrangler.jsonc'))
  cpSync(join(here, 'src'), join(root, 'src'), { recursive: true })
  return root
}
const go = (root: string, env: Record<string, string>) => run({ env: { LICENSE_SERVER_URL: base, CLOUDFLARE_ACCOUNT_ID: 'acct1', ...env }, root, publicKey: derOf(maker), log: () => {} })

describe('license-gated build', () => {
  test('missing key stops the build with instructions to add the build variable', async () => {
    await expect(go(projectRoot(), {})).rejects.toThrow(MESSAGE_MISSING_KEY)
    await expect(go(projectRoot(), { LICENSE_KEY: '   ' })).rejects.toBeInstanceOf(BuildError)
  })

  test('an invalid key stops the build before any download', async () => {
    const root = projectRoot()
    await expect(go(root, { LICENSE_KEY: 'WRONG' })).rejects.toThrow('not valid')
    expect(readFileSync(join(root, 'src/index.ts'), 'utf8')).toContain('not installed yet')
  })

  test('a valid license with no published release says so', async () => {
    await expect(go(projectRoot(), { LICENSE_KEY: 'UNRELEASED' })).rejects.toThrow('no release has been published')
  })

  test('a good key installs only src/ and schema/, merges config and keeps the stub identity', async () => {
    zipToServe = release(maker, GOOD_FILES)
    const root = projectRoot()
    const result = await go(root, { LICENSE_KEY: 'GOOD-KEY' })
    expect(result.version).toBe('1.2.3')
    expect(readFileSync(join(root, 'worker.js'), 'utf8')).toContain('real product')
    expect(readFileSync(join(root, 'src/index.ts'), 'utf8')).toContain('not installed yet') // untouched placeholder
    expect(JSON.parse(readFileSync(join(root, 'wrangler.jsonc'), 'utf8')).main).toBe('worker.js')
    expect(existsSync(join(root, 'schema/migrations/0001_init.sql'))).toBe(true)
    expect(existsSync(join(root, 'scripts/update.ts'))).toBe(false)
    const config = JSON.parse(readFileSync(join(root, 'wrangler.jsonc'), 'utf8'))
    expect(config.name).toBe('submitry')
    expect(config.d1_databases[0].binding).toBe('DB')
    expect(config.vars).toEqual({ PRODUCT_SLUG: 'submitry', LICENSE_KEY: 'GOOD-KEY' })
    expect(config.compatibility_date).toBe('2026-10-01')
  })

  test('a release signed by someone else installs nothing', async () => {
    zipToServe = release(attacker, GOOD_FILES)
    const root = projectRoot()
    await expect(go(root, { LICENSE_KEY: 'GOOD-KEY' })).rejects.toThrow('Release rejected')
    expect(readFileSync(join(root, 'src/index.ts'), 'utf8')).toContain('not installed yet')
  })

  test('a tampered file or smuggled path installs nothing', async () => {
    zipToServe = release(maker, { ...GOOD_FILES, 'worker.js': 'tampered' }, GOOD_FILES)
    await expect(go(projectRoot(), { LICENSE_KEY: 'GOOD-KEY' })).rejects.toThrow('hash mismatch')
    zipToServe = release(maker, { ...GOOD_FILES, '../outside.txt': 'x' })
    await expect(go(projectRoot(), { LICENSE_KEY: 'GOOD-KEY' })).rejects.toThrow('unsafe path')
  })

  test('a download URL that is not https is refused (except localhost for tests)', async () => {
    zipToServe = release(maker, GOOD_FILES)
    downloadUrlOverride = 'http://evil.example/dl'
    await expect(go(projectRoot(), { LICENSE_KEY: 'GOOD-KEY' })).rejects.toThrow('non-https')
    downloadUrlOverride = null
  })

  test('the download identifies the deployment by Cloudflare account only', async () => {
    zipToServe = release(maker, GOOD_FILES)
    await go(projectRoot(), { LICENSE_KEY: 'GOOD-KEY' })
    expect(seenDeployments.at(-1)).toBe('cf-account:acct1')
    await go(projectRoot(), { LICENSE_KEY: 'GOOD-KEY', CLOUDFLARE_ACCOUNT_ID: 'acct1' }) // same account again: same identity
    expect(seenDeployments.at(-1)).toBe('cf-account:acct1')
  })

  test('a license already used by another deployment stops the build with a clear message', async () => {
    zipToServe = release(maker, GOOD_FILES)
    const root = projectRoot()
    await expect(go(root, { LICENSE_KEY: 'GOOD-KEY', CLOUDFLARE_ACCOUNT_ID: 'acct-used' })).rejects.toThrow('already used by another deployment')
    expect(readFileSync(join(root, 'src/index.ts'), 'utf8')).toContain('not installed yet')
  })

  test('a build without an account id cannot identify itself and stops', async () => {
    await expect(go(projectRoot(), { LICENSE_KEY: 'GOOD-KEY', CLOUDFLARE_ACCOUNT_ID: '' })).rejects.toThrow('Cannot identify this Cloudflare account')
  })

  test('the license server must be https in a real build', async () => {
    await expect(run({ env: { LICENSE_KEY: 'x', LICENSE_SERVER_URL: 'http://evil.example' }, root: projectRoot(), log: () => {} })).rejects.toThrow('must be https')
  })
})

describe('where the Worker is reachable', () => {
  test('keeps dashboard variables across builds and leaves workers.dev on by default', async () => {
    zipToServe = release(maker, GOOD_FILES)
    const root = projectRoot()
    await go(root, { LICENSE_KEY: 'GOOD-KEY' })
    const config = JSON.parse(readFileSync(join(root, 'wrangler.jsonc'), 'utf8'))
    expect(config.keep_vars).toBe(true)
    expect(config.workers_dev).toBe(true)
    expect(config.routes).toBeUndefined()
  })

  test('CUSTOM_DOMAIN becomes a custom-domain route and workers.dev can be switched off', async () => {
    zipToServe = release(maker, GOOD_FILES)
    const root = projectRoot()
    await go(root, { LICENSE_KEY: 'GOOD-KEY', CUSTOM_DOMAIN: ' Forms.Agency.com ', WORKERS_DEV: 'false' })
    const config = JSON.parse(readFileSync(join(root, 'wrangler.jsonc'), 'utf8'))
    expect(config.routes).toEqual([{ pattern: 'forms.agency.com', custom_domain: true }])
    expect(config.workers_dev).toBe(false)
  })

  test('a malformed CUSTOM_DOMAIN or no address at all stops the build before any download', () => {
    for (const bad of ['https://forms.agency.com', 'forms.agency.com/path', 'localhost', 'forms agency.com']) {
      expect(() => addressSettings({ CUSTOM_DOMAIN: bad })).toThrow('CUSTOM_DOMAIN')
    }
    expect(() => addressSettings({ WORKERS_DEV: 'false' })).toThrow('without any address')
  })
})

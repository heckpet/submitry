// Runs in the Cloudflare build, before deploy. The only thing that decides whether anything gets deployed:
//   1. LICENSE_KEY (a build variable) must be present and accepted by the license server,
//   2. the downloaded release must carry a valid signature and matching file hashes,
// otherwise this script exits non-zero, the build fails, and the Worker that is already running stays as it is.
// Never prints or stores the license key anywhere but the (private) Worker configuration.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PUBLIC_KEY_DER_BASE64 } from './public-key.mjs'
import { verifyRelease } from './verify.mjs'

export class BuildError extends Error {}

const SLUG = 'submitry'
const isLocal = (u) => u.startsWith('http://localhost') || u.startsWith('http://127.0.0.1')
// Only the pre-bundled Worker and the migrations are installed; the release's source tree is not needed here.
const installable = (p) => p === 'worker.js' || p.startsWith('schema/')

export const MESSAGE_MISSING_KEY =
  'LICENSE_KEY is missing. In the Cloudflare dashboard open this Worker, go to Settings > Build > Build variables and secrets, ' +
  'add LICENSE_KEY with your license key (tick Encrypt) and save. The first build of a new Worker cannot be retried, so start a new one: change any build setting and save, or push a commit to this repository.'

const HOSTNAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/

/**
 * Where the Worker is reachable. Optional build variables:
 *   CUSTOM_DOMAIN  a hostname in a zone of this Cloudflare account, for example forms.agency.com (Cloudflare creates DNS and certificate)
 *   WORKERS_DEV    "false" turns the workers.dev address off (default on, so a fresh install can be opened at once)
 * Both are applied on every build; wrangler reverts a dashboard toggle to what this config says.
 */
export function addressSettings(env) {
  const raw = (env.CUSTOM_DOMAIN ?? '').trim().toLowerCase()
  if (raw && !HOSTNAME.test(raw)) throw new BuildError(`CUSTOM_DOMAIN must be a bare hostname such as forms.example.com (no https://, no path). Got: ${raw}`)
  const workersDev = (env.WORKERS_DEV ?? '').trim().toLowerCase() !== 'false'
  if (!raw && !workersDev) throw new BuildError('WORKERS_DEV=false would leave the Worker without any address. Set CUSTOM_DOMAIN as well, or remove WORKERS_DEV.')
  return { workers_dev: workersDev, ...(raw ? { routes: [{ pattern: raw, custom_domain: true }] } : {}) }
}

export async function run({ env, root, publicKey = PUBLIC_KEY_DER_BASE64, fetchImpl = fetch, log = console.log }) {
  const key = (env.LICENSE_KEY ?? '').trim()
  if (!key) throw new BuildError(MESSAGE_MISSING_KEY)

  const address = addressSettings(env)
  const base = (env.LICENSE_SERVER_URL ?? 'https://license.littlebig.co').replace(/\/$/, '')
  if (!base.startsWith('https://') && !isLocal(base)) throw new BuildError('LICENSE_SERVER_URL must be https')

  const info = await fetchImpl(`${base}/v1/update/${SLUG}?license_key=${encodeURIComponent(key)}`, { signal: AbortSignal.timeout(20000) })
  if (info.status === 401) throw new BuildError('This license key is not valid for Submitry (expired, wrong key or wrong product). Nothing was deployed.')
  if (info.status === 404) throw new BuildError('Your license is valid, but no release has been published yet.')
  if (!info.ok) throw new BuildError(`The license server answered ${info.status}. Start a new build in a minute (push a commit or press Retry build on the latest build).`)
  const release = await info.json()
  if (typeof release.version !== 'string' || typeof release.download_url !== 'string') throw new BuildError('Unexpected answer from the license server')
  if (!release.download_url.startsWith('https://') && !isLocal(release.download_url)) throw new BuildError('Refusing a non-https download URL')

  // One license serves one Cloudflare account: the account id identifies the deployment to the license server, so a retry or a
  // renamed Worker never uses up a second slot.
  const configPath = join(root, 'wrangler.jsonc')
  const config = JSON.parse(readFileSync(configPath, 'utf8'))
  const account = (env.CLOUDFLARE_ACCOUNT_ID ?? '').trim()
  if (!account) throw new BuildError('Cannot identify this Cloudflare account (CLOUDFLARE_ACCOUNT_ID is missing in the build environment).')
  const downloadUrl = new URL(release.download_url)
  downloadUrl.searchParams.set('deployment', `cf-account:${account}`)

  log(`Downloading Submitry ${release.version} ...`)
  const zip = await fetchImpl(downloadUrl, { signal: AbortSignal.timeout(60000) })
  if (zip.status === 403) {
    throw new BuildError(
      'This license is already used by another deployment (one license covers one deployment). Nothing was deployed. ' +
        'If you moved to another Cloudflare account, ask for the old one to be released.',
    )
  }
  if (!zip.ok) throw new BuildError(`Download failed (${zip.status})`)

  let verified
  try {
    verified = verifyRelease(await zip.arrayBuffer(), publicKey)
  } catch (err) {
    throw new BuildError(`Release rejected: ${err instanceof Error ? err.message : err}`)
  }
  if (verified.version !== release.version) throw new BuildError(`Release says ${verified.version}, server announced ${release.version}`)

  for (const [path, bytes] of Object.entries(verified.files)) {
    if (!installable(path)) continue
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), bytes)
  }

  // Merge the release's runtime settings into this project's config. Name and D1 binding stay the stub's.
  const fragmentBytes = verified.files['worker.config.json']
  if (!fragmentBytes) throw new BuildError('Release has no worker.config.json')
  const fragment = JSON.parse(Buffer.from(fragmentBytes).toString('utf8'))
  for (const field of ['main', 'compatibility_date', 'compatibility_flags', 'observability']) if (fragment[field] !== undefined) config[field] = fragment[field]
  config.vars = { ...fragment.vars, LICENSE_KEY: key }
  // Without this, wrangler deletes variables the customer added in the dashboard (ACCESS_*, plain-text settings) on every build. Secrets were never affected.
  config.keep_vars = true
  Object.assign(config, address)
  writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n')

  log(`Submitry ${verified.version} is ready to deploy.`)
  return { version: verified.version }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  run({ env: process.env, root: process.cwd() }).catch((err) => {
    console.error(`\nBUILD STOPPED: ${err instanceof Error ? err.message : err}\n`)
    process.exit(1)
  })
}

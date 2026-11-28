// Verifies a signed Submitry release zip. The public key is passed as base64 of its SPKI DER encoding. Used by the CLI updater and, as an identical copy, by the
// public deploy stub's build step. Plain ESM + Node APIs only so it runs in any build environment.
//
// A release contains MANIFEST.json ({ name, version, files: { path: sha256hex } }) and MANIFEST.sig
// (base64 Ed25519 signature over the exact bytes of MANIFEST.json). Every other file in the zip must be
// listed in the manifest with a matching hash, so a swapped or added file fails the check.
import { createHash, createPublicKey, verify } from 'node:crypto'
import { unzipSync } from 'fflate'

const MAX_FILE_BYTES = 10 * 1024 * 1024
const MAX_FILES = 2000

function safePath(path) {
  return !(path.startsWith('/') || path.includes('\\') || path.split('/').includes('..') || path.includes('\0') || path === '')
}

/** @returns {{ version: string, files: Record<string, Uint8Array> }} */
export function verifyRelease(zipBytes, publicKeyDerBase64) {
  let entries
  try {
    entries = unzipSync(new Uint8Array(zipBytes), { filter: (f) => f.originalSize <= MAX_FILE_BYTES })
  } catch (err) {
    throw new Error(`release is not a readable zip (${err instanceof Error ? err.message : err})`)
  }
  const names = Object.keys(entries).filter((n) => !n.endsWith('/'))
  if (names.length > MAX_FILES) throw new Error('release has too many files')

  const manifestBytes = entries['MANIFEST.json']
  const sigBytes = entries['MANIFEST.sig']
  if (!manifestBytes || !sigBytes) throw new Error('release is not signed (MANIFEST.json or MANIFEST.sig is missing)')

  const signature = Buffer.from(Buffer.from(sigBytes).toString('utf8').trim(), 'base64')
  let valid = false
  try {
    valid = verify(null, Buffer.from(manifestBytes), createPublicKey({ key: Buffer.from(publicKeyDerBase64, 'base64'), format: 'der', type: 'spki' }), signature)
  } catch {
    valid = false
  }
  if (!valid) throw new Error('release signature is invalid: refusing to use it')

  const manifest = JSON.parse(Buffer.from(manifestBytes).toString('utf8'))
  if (typeof manifest.version !== 'string' || typeof manifest.files !== 'object' || manifest.files === null) throw new Error('manifest is malformed')

  const files = {}
  for (const path of names) {
    if (path === 'MANIFEST.json' || path === 'MANIFEST.sig') continue
    if (!safePath(path)) throw new Error(`release contains an unsafe path: ${path}`)
    const expected = manifest.files[path]
    if (!expected) throw new Error(`release contains a file the manifest does not list: ${path}`)
    const actual = createHash('sha256').update(entries[path]).digest('hex')
    if (actual !== expected) throw new Error(`hash mismatch for ${path}`)
    files[path] = entries[path]
  }
  for (const path of Object.keys(manifest.files)) {
    if (!safePath(path) || !(path in files)) throw new Error(`manifest lists a file that is missing: ${path}`)
  }
  return { version: manifest.version, files }
}

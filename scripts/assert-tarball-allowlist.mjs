#!/usr/bin/env node
// Tarball-allowlist and reducer-wheel gate for the published CLI package — VENDORED standalone copy.
//
// AUTHORED IN THE MONOREPO at packages/cli/mirror/scripts/assert-tarball-allowlist.mjs.
// Edit it there ONLY — this file is DELIVERED to the public deterministic-sh/cli
// repo as scripts/assert-tarball-allowlist.mjs by the mirror workflow
// (scripts/workflows/assemble-cli-mirror.mjs). The public repo has no
// node_modules, so it uses node: built-ins only. The monorepo imports its
// exports (the CLI release build in packages/cli/scripts/build-reducer.mjs and
// the mirror assembler), so every gate shares one ZIP interpretation and one
// wheel allowlist.
//
// The published package holds exactly README.md, LICENSE, package.json,
// dist/cli.js and the Python reducer pair under dist/reducer/ (the wheel and
// its constraints file). The reducer version comes from the
// DETERMINISTIC_EXTRACT_VERSION constant bundled into dist/cli.js, so a wheel
// built for another version fails.
//
// CLI: assert-tarball-allowlist.mjs [<pack.json>] [--package-root <dir>] [--extract-wheel <dir>]
//   <pack.json>        `npm pack --json` output, or a `{ files: [{ path }] }` list built from
//                      the real tarball; every path must be allowlisted and the three dist
//                      files must be listed.
//   --package-root     the package directory whose dist/ and wheel are inspected (default: cwd).
//   --extract-wheel    after every check passes, writes the validated wheel members into this
//                      new directory so gitleaks can scan them (gitleaks does not open wheels).
// Exit 0 when everything passes, 1 on a gate failure, 2 on a usage or input-shape error.
// publish-cli.yml runs it against the committed dist, the dry-run pack and the real tarball,
// before the npm-publish environment approval gate.

import { Buffer } from 'node:buffer'
import {
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve, sep } from 'node:path'
import process from 'node:process'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { crc32, inflateRawSync } from 'node:zlib'

const LOCAL_SIG = 0x04034b50
const CENTRAL_SIG = 0x02014b50
const EOCD_SIG = 0x06054b50
const EOCD_SIZE = 22
const MAX_COMMENT = 0xffff
const MAX_MEMBER_BYTES = 16 * 1024 * 1024
const S_IFMT = 0o170000
const S_IFREG = 0o100000

const utf8 = new TextDecoder('utf-8', { fatal: true })

function zipError(message) {
  return new Error(`zip: ${message}`)
}

/**
 * Parses a ZIP archive into `[{ name, method, data }]` in central-directory
 * order, inflating every member. Throws on anything outside the plain,
 * single-disk, unencrypted stored/deflate subset a hatchling wheel uses, and
 * whenever the central directory and a local header could be read two ways.
 */
export function readZipEntries(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < EOCD_SIZE) throw zipError('archive too short')

  // The end record must close the archive: a declared comment may follow it,
  // but nothing else, so no reader can find a different end record.
  let eocd = -1
  const lowest = Math.max(0, buffer.length - EOCD_SIZE - MAX_COMMENT)
  for (let p = buffer.length - EOCD_SIZE; p >= lowest; p--) {
    if (
      buffer.readUInt32LE(p) === EOCD_SIG &&
      p + EOCD_SIZE + buffer.readUInt16LE(p + 20) === buffer.length
    ) {
      eocd = p
      break
    }
  }
  if (eocd === -1) throw zipError('no end-of-central-directory record at the end of the archive')

  const disk = buffer.readUInt16LE(eocd + 4)
  const cdDisk = buffer.readUInt16LE(eocd + 6)
  const diskEntries = buffer.readUInt16LE(eocd + 8)
  const total = buffer.readUInt16LE(eocd + 10)
  const cdSize = buffer.readUInt32LE(eocd + 12)
  const cdOffset = buffer.readUInt32LE(eocd + 16)
  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw zipError('ZIP64 archives are not supported')
  }
  if (disk !== 0 || cdDisk !== 0 || diskEntries !== total) {
    throw zipError('multi-disk archives are not supported')
  }
  if (cdOffset + cdSize !== eocd) {
    throw zipError('central directory does not end at the end record')
  }

  const central = []
  let p = cdOffset
  for (let i = 0; i < total; i++) {
    if (p + 46 > eocd || buffer.readUInt32LE(p) !== CENTRAL_SIG) {
      throw zipError(`central directory entry ${i} is malformed`)
    }
    const flags = buffer.readUInt16LE(p + 8)
    const method = buffer.readUInt16LE(p + 10)
    const crc = buffer.readUInt32LE(p + 16)
    const compressedSize = buffer.readUInt32LE(p + 20)
    const uncompressedSize = buffer.readUInt32LE(p + 24)
    const nameLength = buffer.readUInt16LE(p + 28)
    const extraLength = buffer.readUInt16LE(p + 30)
    const commentLength = buffer.readUInt16LE(p + 32)
    const diskStart = buffer.readUInt16LE(p + 34)
    const externalAttr = buffer.readUInt32LE(p + 38)
    const localOffset = buffer.readUInt32LE(p + 42)
    const end = p + 46 + nameLength + extraLength + commentLength
    if (end > eocd) throw zipError(`central directory entry ${i} runs past the directory`)
    const nameBytes = buffer.subarray(p + 46, p + 46 + nameLength)
    let name
    try {
      name = utf8.decode(nameBytes)
    } catch {
      throw zipError(`central directory entry ${i} has a name that is not UTF-8`)
    }
    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localOffset === 0xffffffff
    ) {
      throw zipError(`${name}: ZIP64 entries are not supported`)
    }
    if (diskStart !== 0) throw zipError(`${name}: multi-disk entries are not supported`)
    // Bit 0 is traditional encryption, bit 6 strong encryption.
    if (flags & 0x0041) throw zipError(`${name}: encrypted entries are not supported`)
    if (method !== 0 && method !== 8) {
      throw zipError(`${name}: compression method ${method} is not stored (0) or deflate (8)`)
    }
    // Python's zipfile (and so hatchling) writes some members with permission
    // bits but no file-type bits; only a type other than regular is rejected.
    const mode = externalAttr >>> 16
    const fileType = mode & S_IFMT
    if (fileType !== 0 && fileType !== S_IFREG) {
      throw zipError(`${name}: not a regular file (mode 0${mode.toString(8)})`)
    }
    if (uncompressedSize > MAX_MEMBER_BYTES || compressedSize > MAX_MEMBER_BYTES) {
      throw zipError(`${name}: larger than ${MAX_MEMBER_BYTES} bytes`)
    }
    central.push({
      name,
      nameBytes,
      flags,
      method,
      crc,
      compressedSize,
      uncompressedSize,
      localOffset,
    })
    p = end
  }
  if (p !== eocd) throw zipError('central directory size disagrees with its entries')

  // Each payload must end before the next local header (or the central
  // directory), which also rules out overlapping or shared records.
  const offsets = central.map((e) => e.localOffset).sort((a, b) => a - b)
  for (let i = 1; i < offsets.length; i++) {
    if (offsets[i] === offsets[i - 1]) throw zipError('two entries share one local header')
  }
  const boundaryAfter = (offset) => {
    const next = offsets.find((o) => o > offset)
    return next ?? cdOffset
  }

  return central.map((entry) => {
    const { name, localOffset } = entry
    const boundary = boundaryAfter(localOffset)
    if (localOffset + 30 > boundary || buffer.readUInt32LE(localOffset) !== LOCAL_SIG) {
      throw zipError(`${name}: local header is missing or out of bounds`)
    }
    const localFlags = buffer.readUInt16LE(localOffset + 6)
    const localMethod = buffer.readUInt16LE(localOffset + 8)
    const localNameLength = buffer.readUInt16LE(localOffset + 26)
    const localExtraLength = buffer.readUInt16LE(localOffset + 28)
    const dataStart = localOffset + 30 + localNameLength + localExtraLength
    if (dataStart > boundary) throw zipError(`${name}: local header runs past the next record`)
    const localName = buffer.subarray(localOffset + 30, localOffset + 30 + localNameLength)
    if (!localName.equals(entry.nameBytes)) {
      throw zipError(`${name}: local header names a different file`)
    }
    if (localMethod !== entry.method || localFlags !== entry.flags) {
      throw zipError(`${name}: local header method or flags differ from the central directory`)
    }
    if (dataStart + entry.compressedSize > boundary) {
      throw zipError(`${name}: payload runs past the next record`)
    }
    const payload = buffer.subarray(dataStart, dataStart + entry.compressedSize)

    let data
    if (entry.method === 0) {
      data = Buffer.from(payload)
    } else {
      try {
        // Bounded by the declared size (already capped above); a larger stream throws.
        data = inflateRawSync(payload, { maxOutputLength: Math.max(1, entry.uncompressedSize) })
      } catch (err) {
        throw zipError(
          `${name}: deflate stream is invalid or larger than declared (${err.message})`,
        )
      }
    }
    if (data.length !== entry.uncompressedSize) {
      throw zipError(
        `${name}: inflated size ${data.length} differs from declared ${entry.uncompressedSize}`,
      )
    }
    if (crc32(data) >>> 0 !== entry.crc) throw zipError(`${name}: CRC-32 mismatch`)
    return { name, method: entry.method, data }
  })
}

export function reducerWheelName(version) {
  return `deterministic_extract-${version}-py3-none-any.whl`
}

/** The publishable package paths, relative to the package root. */
export function expectedTarballPaths(version) {
  return ['README.md', 'LICENSE', 'package.json', ...expectedDistPaths(version)]
}

function expectedDistPaths(version) {
  return [
    'dist/cli.js',
    `dist/reducer/${reducerWheelName(version)}`,
    'dist/reducer/constraints.txt',
  ]
}

/** Reads the reducer version esbuild inlined into dist/cli.js; exactly one assignment must exist. */
export function readBundledReducerVersion(cliJsText) {
  const matches = [
    ...cliJsText.matchAll(/\bDETERMINISTIC_EXTRACT_VERSION\s*=\s*(["'])([^"'\r\n]*)\1/g),
  ]
  if (matches.length !== 1) {
    throw new Error(
      `expected exactly one DETERMINISTIC_EXTRACT_VERSION assignment in the bundle, found ${matches.length}`,
    )
  }
  const version = matches[0][2]
  // Kept to characters that are safe inside a file name.
  if (!/^[0-9][0-9A-Za-z.]*$/.test(version)) {
    throw new Error(
      `bundled DETERMINISTIC_EXTRACT_VERSION is not a plain version: ${JSON.stringify(version)}`,
    )
  }
  return version
}

function isSafeMemberName(name) {
  return (
    name.length > 0 &&
    !name.startsWith('/') &&
    !name.includes('\\') &&
    !name.includes('\0') &&
    name.split('/').every((segment) => segment !== '' && segment !== '.' && segment !== '..')
  )
}

/**
 * Checks a reducer wheel against the member allowlist and its METADATA.
 * Returns a list of violation strings; empty means the wheel may ship.
 */
export function inspectReducerWheel(buffer, version) {
  let entries
  try {
    entries = readZipEntries(buffer)
  } catch (err) {
    return [`unreadable wheel: ${err.message}`]
  }
  const info = `deterministic_extract-${version}.dist-info`
  const exact = new Set([
    'deterministic_extract/py.typed',
    `${info}/METADATA`,
    `${info}/WHEEL`,
    `${info}/RECORD`,
    `${info}/entry_points.txt`,
    `${info}/licenses/LICENSE`,
  ])
  const violations = []
  const seen = new Map()
  for (const { name, data } of entries) {
    if (seen.has(name)) {
      violations.push(`duplicate member: ${JSON.stringify(name)}`)
      continue
    }
    seen.set(name, data)
    if (!isSafeMemberName(name)) {
      violations.push(`unsafe member name: ${JSON.stringify(name)}`)
    } else if (
      !exact.has(name) &&
      !(name.startsWith('deterministic_extract/') && name.endsWith('.py'))
    ) {
      violations.push(`member outside the allowlist: ${name}`)
    }
  }
  for (const required of [
    `${info}/METADATA`,
    `${info}/WHEEL`,
    `${info}/RECORD`,
    `${info}/licenses/LICENSE`,
  ]) {
    if (!seen.has(required)) violations.push(`missing member: ${required}`)
  }

  const metadata = seen.get(`${info}/METADATA`)
  if (metadata) {
    // Core metadata headers end at the first blank line; the description body follows.
    const text = metadata.toString('utf8')
    const headers = text.split(/\r?\n\r?\n/, 1)[0].split(/\r?\n/)
    for (const [field, value] of [
      ['Name', 'deterministic-extract'],
      ['Version', version],
      ['License-Expression', 'MIT'],
    ]) {
      const found = headers.filter((line) => line.startsWith(`${field}:`))
      if (found.length !== 1 || found[0] !== `${field}: ${value}`) {
        violations.push(`METADATA must contain exactly one "${field}: ${value}" line`)
      }
    }
  }
  return violations
}

/**
 * Writes validated wheel members into `dir`, which must not exist yet. Every
 * path is re-checked to stay inside `dir`, and files are created exclusively,
 * so a duplicate or a crafted name cannot overwrite anything.
 */
export function writeWheelMembers(entries, dir) {
  const root = resolve(dir)
  const targets = entries.map(({ name, data }) => {
    const target = resolve(root, name)
    if (!isSafeMemberName(name) || !target.startsWith(root + sep)) {
      throw new Error(`refusing to write member outside ${root}: ${JSON.stringify(name)}`)
    }
    return { target, data }
  })
  mkdirSync(root)
  for (const { target, data } of targets) {
    mkdirSync(dirname(target), { recursive: true })
    writeFileSync(target, data, { flag: 'wx' })
  }
}

function listFiles(root, prefix = '') {
  const out = []
  for (const entry of readdirSync(join(root, prefix))) {
    const rel = prefix ? `${prefix}/${entry}` : entry
    const st = lstatSync(join(root, rel))
    if (st.isDirectory()) out.push(...listFiles(root, rel))
    else out.push(st.isFile() ? rel : `${rel} (not a regular file)`)
  }
  return out
}

class UsageError extends Error {}

function readPackPaths(file) {
  let parsed
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    throw new UsageError(`cannot read pack JSON at ${file}: ${err.message}`)
  }
  // npm pack --json emits an array whose first element has `files: [{ path }]`.
  const desc = Array.isArray(parsed) ? parsed[0] : parsed
  if (!desc || !Array.isArray(desc.files)) {
    throw new UsageError(`unrecognized npm-pack JSON shape at ${file}`)
  }
  return desc.files.map((f) => (typeof f === 'string' ? f : f?.path))
}

function main() {
  let values
  let positionals
  try {
    ;({ values, positionals } = parseArgs({
      allowPositionals: true,
      options: {
        'package-root': { type: 'string' },
        'extract-wheel': { type: 'string' },
      },
    }))
    if (positionals.length > 1) throw new UsageError('at most one pack JSON path')
  } catch (err) {
    process.stderr.write(
      `assert-tarball-allowlist: ${err.message}\nusage: assert-tarball-allowlist.mjs [<pack.json>] [--package-root <dir>] [--extract-wheel <dir>]\n`,
    )
    return 2
  }

  const root = resolve(values['package-root'] ?? '.')
  const failures = []

  let version
  try {
    version = readBundledReducerVersion(readFileSync(join(root, 'dist/cli.js'), 'utf8'))
  } catch (err) {
    process.stderr.write(
      `assert-tarball-allowlist: FAIL — ${join(root, 'dist/cli.js')}: ${err.message}\n`,
    )
    return 1
  }
  const wheelPath = `dist/reducer/${reducerWheelName(version)}`
  const allowed = new Set(expectedTarballPaths(version))
  const distPaths = expectedDistPaths(version)

  let packCount
  if (positionals.length === 1) {
    let paths
    try {
      paths = readPackPaths(positionals[0])
    } catch (err) {
      process.stderr.write(`assert-tarball-allowlist: ${err.message}\n`)
      return err instanceof UsageError ? 2 : 1
    }
    packCount = paths.length
    // `npm pack --json` paths are relative to the package root; `tar -tzf`
    // paths carry the archive's `package/` prefix.
    const normalized = paths.map((p) =>
      typeof p === 'string' && p.startsWith('package/') ? p.slice('package/'.length) : p,
    )
    for (const p of normalized) {
      if (typeof p !== 'string' || !allowed.has(p)) {
        failures.push(`pack list path outside the allowlist: ${String(p)}`)
      }
    }
    for (const p of distPaths) {
      if (!normalized.includes(p)) failures.push(`pack list is missing ${p}`)
    }
  }

  let distFiles = []
  try {
    distFiles = listFiles(join(root, 'dist')).map((p) => `dist/${p}`)
  } catch (err) {
    failures.push(`cannot list ${join(root, 'dist')}: ${err.message}`)
  }
  for (const p of distFiles) {
    if (!distPaths.includes(p)) failures.push(`unexpected file in dist: ${p}`)
  }
  for (const p of distPaths) {
    if (!distFiles.includes(p)) failures.push(`missing from dist: ${p}`)
  }

  let wheel
  if (distFiles.includes(wheelPath)) {
    wheel = readFileSync(join(root, wheelPath))
    for (const v of inspectReducerWheel(wheel, version)) failures.push(`${wheelPath}: ${v}`)
  }

  if (failures.length > 0) {
    process.stderr.write('assert-tarball-allowlist: FAIL\n')
    for (const f of failures) process.stderr.write(`  ${f}\n`)
    return 1
  }

  if (values['extract-wheel']) {
    try {
      writeWheelMembers(readZipEntries(wheel), values['extract-wheel'])
    } catch (err) {
      process.stderr.write(`assert-tarball-allowlist: FAIL — --extract-wheel: ${err.message}\n`)
      return 1
    }
  }

  const packNote = packCount === undefined ? '' : `, ${packCount} pack path(s) inside the allowlist`
  process.stdout.write(
    `assert-tarball-allowlist: ok (reducer ${version}${packNote})\n${distPaths.map((p) => `  ${p}\n`).join('')}`,
  )
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  process.exitCode = main()
}

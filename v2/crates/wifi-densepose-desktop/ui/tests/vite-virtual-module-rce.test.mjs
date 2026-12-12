/**
 * Spec for CVE-2026-140097 on the desktop UI dev server.
 *
 * These tests fail while vite 6.4.1 is installed. They pass once the dev
 * server no longer evaluates request text from the __vite-browser-external
 * and __vite-optional-peer-dep virtual modules.
 *
 * Run from v2/crates/wifi-densepose-desktop/ui:
 *   npm ci --ignore-scripts
 *   node --test tests/vite-virtual-module-rce.test.mjs
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const viteBin = path.join(uiRoot, 'node_modules', 'vite', 'bin', 'vite.js')
const port = 20000 + (process.pid % 20000)

function markerPath(name) {
  return path.join(os.tmpdir(), `ruview-vite-${name}-${process.pid}.txt`)
}

// The suffix is interpolated into generated JavaScript. It must not contain
// ":" because the optional-peer-dep id is split on that character. The worker
// transform evaluates the options expression in the dev-server process.
function requestSuffix(marker) {
  const body =
    'return globalThis.process.getBuiltinModule("fs").writeFileSync(' +
    JSON.stringify(marker) +
    ',"executed")'
  return (
    '`);new Worker(new URL("/x",import.meta.url),globalThis.constructor.constructor(' +
    JSON.stringify(body) +
    ')());/*'
  )
}

function modulePath(id) {
  return '/@id/' + encodeURI(id)
}

function request(hostHeader, urlPath) {
  const hostname = hostHeader.slice(0, hostHeader.lastIndexOf(':'))
  const requestPort = Number(hostHeader.slice(hostHeader.lastIndexOf(':') + 1))
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: hostname,
        port: requestPort,
        path: urlPath,
        method: 'GET',
        headers: {
          host: hostHeader,
          'sec-fetch-dest': 'script',
        },
      },
      (res) => {
        res.resume()
        res.on('end', () => resolve(res.statusCode))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

describe('desktop Vite dev server virtual modules', () => {
  /** @type {import('node:child_process').ChildProcess | undefined} */
  let child
  let logs = ''
  let networkHost = ''

  before(async () => {
    assert.equal(
      fs.existsSync(viteBin),
      true,
      'install desktop UI dependencies with npm ci before running this test',
    )
    child = spawn(
      process.execPath,
      [viteBin, '--host', '--port', String(port), '--strictPort'],
      {
        cwd: uiRoot,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    child.stdout?.on('data', (chunk) => {
      logs += chunk
    })
    child.stderr?.on('data', (chunk) => {
      logs += chunk
    })
    const deadline = Date.now() + 15000
    while (!logs.includes('Network:') && Date.now() < deadline) {
      if (child.exitCode != null) break
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    assert.match(
      logs,
      /Network:\s+http:\/\/\S+/,
      `vite --host did not publish a network address:\n${logs}`,
    )
    networkHost = logs.match(/Network:\s+http:\/\/([^/\s]+)/)[1]
  })

  after(() => {
    child?.kill('SIGKILL')
    for (const name of ['browser-external', 'optional-peer-dep']) {
      fs.rmSync(markerPath(name), { force: true })
    }
  })

  test('__vite-browser-external request does not run code in the dev server', async () => {
    const marker = markerPath('browser-external')
    fs.rmSync(marker, { force: true })
    const status = await request(
      networkHost,
      modulePath('__vite-browser-external:' + requestSuffix(marker)),
    )
    assert.equal(
      fs.existsSync(marker),
      false,
      `status ${status}: the dev server wrote ${marker} while transforming __vite-browser-external`,
    )
  })

  test('__vite-optional-peer-dep request does not run code in the dev server', async () => {
    const marker = markerPath('optional-peer-dep')
    fs.rmSync(marker, { force: true })
    const status = await request(
      networkHost,
      modulePath(
        '__vite-optional-peer-dep:' + requestSuffix(marker) + ':parent',
      ),
    )
    assert.equal(
      fs.existsSync(marker),
      false,
      `status ${status}: the dev server wrote ${marker} while transforming __vite-optional-peer-dep`,
    )
  })
})

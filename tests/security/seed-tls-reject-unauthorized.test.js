'use strict';

/**
 * Spec for Seed HTTPS clients that attach a bearer token.
 *
 * An untrusted peer (self-signed certificate, not a trust anchor) must not
 * receive the HTTP request. These tests fail while certificate verification
 * is disabled, and pass once the client refuses that peer before sending.
 *
 * Run from the repository root:
 *   node --test tests/security/seed-tls-reject-unauthorized.test.js
 */

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const dgram = require('node:dgram');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const PRELOAD = path.join(__dirname, 'preload-optional-native.cjs');
const SPECTROGRAM = path.join(REPO_ROOT, 'scripts', 'csi-spectrogram.js');
const CAMERA_FREE = path.join(REPO_ROOT, 'scripts', 'train-camera-free.js');
const TOKEN_ENV = 'SEED_TOKEN';
const PLACEHOLDER_TOKEN = 'placeholder-seed-token';

function childEnv() {
  const env = { ...process.env, [TOKEN_ENV]: PLACEHOLDER_TOKEN };
  delete env.NODE_TLS_REJECT_UNAUTHORIZED;
  delete env.NODE_EXTRA_CA_CERTS;
  delete env.SSL_CERT_FILE;
  return env;
}

function makeUntrustedCert(dir) {
  const { spawnSync } = require('node:child_process');
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  const result = spawnSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048',
    '-keyout', key, '-out', cert,
    '-days', '1', '-nodes',
    '-subj', '/CN=untrusted.invalid',
  ], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || 'openssl failed');
  return {
    key: fs.readFileSync(key),
    cert: fs.readFileSync(cert),
  };
}

function listenUntrusted() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seed-tls-'));
  const { key, cert } = makeUntrustedCert(dir);
  const state = { http: [], tlsErrors: 0 };
  const waiters = new Set();
  const notify = () => {
    for (const waiter of waiters) waiter();
  };
  const server = https.createServer({ key, cert }, (req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const authorization = req.headers.authorization || '';
      state.http.push({
        method: req.method,
        url: req.url,
        bearer: authorization.startsWith('Bearer ') && authorization.length > 'Bearer '.length,
        bytes: Buffer.concat(chunks).length,
      });
      const body = req.url.includes('/api/v1/status')
        ? JSON.stringify({
          device_id: '0123456789abcdef',
          total_vectors: 0,
          epoch: 1,
          dimension: 8,
        })
        : '{}';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(body);
      notify();
    });
  });
  server.on('tlsClientError', () => {
    state.tlsErrors += 1;
    notify();
  });
  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        server,
        port: server.address().port,
        state,
        dir,
        waitForOutcome(timeoutMs) {
          return new Promise((resolveOutcome, rejectOutcome) => {
            const finish = (outcome) => {
              clearTimeout(timer);
              waiters.delete(check);
              resolveOutcome(outcome);
            };
            const check = () => {
              if (state.http.length > 0) finish('http');
              else if (state.tlsErrors > 0) finish('rejected');
            };
            const timer = setTimeout(() => {
              waiters.delete(check);
              rejectOutcome(new Error(
                `timed out with no HTTP request and no TLS alert (http=${state.http.length}, tlsErrors=${state.tlsErrors})`,
              ));
            }, timeoutMs);
            waiters.add(check);
            check();
          });
        },
      });
    });
    server.on('error', reject);
  });
}

function assertRejected(state, outcome) {
  const delivered = state.http.map((req) => `${req.method} ${req.url} bearer=${req.bearer}`).join(', ');
  assert.equal(
    state.http.length,
    0,
    `untrusted certificate peer received HTTP: ${delivered}`,
  );
  assert.equal(outcome, 'rejected', 'client did not fail the TLS handshake');
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function writeSpectrogramFixture(dir) {
  const file = path.join(dir, 'one-frame.csi.jsonl');
  fs.writeFileSync(file, `${JSON.stringify({
    node_id: 1,
    subcarriers: 2,
    iq_hex: '00000000',
    rssi: -40,
    timestamp: 1,
  })}\n`);
  return file;
}

test('spectrogram file ingest does not deliver the request to an untrusted peer', async () => {
  const peer = await listenUntrusted();
  const fixture = writeSpectrogramFixture(peer.dir);
  const child = spawn(process.execPath, [
    '--require', PRELOAD,
    SPECTROGRAM,
    '--file', fixture,
    '--ingest',
    '--window', '1',
    '--stride', '1',
    '--seed-url', `https://127.0.0.1:${peer.port}`,
  ], { cwd: REPO_ROOT, env: childEnv(), stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  child.stdout.on('data', (chunk) => { output += chunk; });
  child.stderr.on('data', (chunk) => { output += chunk; });
  try {
    const outcome = await peer.waitForOutcome(15000);
    assertRejected(peer.state, outcome);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`spectrogram did not exit\n${output}`)), 5000);
      if (child.exitCode !== null) {
        clearTimeout(timer);
        resolve();
        return;
      }
      child.on('close', () => {
        clearTimeout(timer);
        resolve();
      });
    });
    assert.match(output, /DEPTH_ZERO_SELF_SIGNED_CERT|self-signed certificate|UNABLE_TO_VERIFY_LEAF_SIGNATURE|unable to verify the first certificate/);
  } finally {
    child.kill('SIGTERM');
    peer.server.close();
    fs.rmSync(peer.dir, { recursive: true, force: true });
  }
});

test('spectrogram live ingest does not deliver the request to an untrusted peer', async () => {
  const peer = await listenUntrusted();
  const udpPort = await freePort();
  const child = spawn(process.execPath, [
    '--require', PRELOAD,
    SPECTROGRAM,
    '--live',
    '--port', String(udpPort),
    '--ingest',
    '--window', '1',
    '--stride', '1',
    '--seed-url', `https://127.0.0.1:${peer.port}`,
  ], { cwd: REPO_ROOT, env: childEnv(), stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  child.stdout.on('data', (chunk) => { output += chunk; });
  child.stderr.on('data', (chunk) => { output += chunk; });
  const listening = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`live mode did not listen\n${output}`)), 15000);
    child.stdout.on('data', () => {
      if (output.includes('Listening for CSI')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      reject(new Error(`live mode exited ${code}\n${output}`));
    });
  });
  try {
    await listening;
    const socket = dgram.createSocket('udp4');
    await new Promise((resolve, reject) => {
      socket.send(Buffer.from(JSON.stringify({
        node_id: 1,
        subcarriers: 2,
        iq_hex: '00000000',
        rssi: -40,
      })), udpPort, '127.0.0.1', (err) => {
        socket.close();
        if (err) reject(err);
        else resolve();
      });
    });
    const outcome = await peer.waitForOutcome(15000);
    assertRejected(peer.state, outcome);
  } finally {
    child.kill('SIGTERM');
    peer.server.close();
    fs.rmSync(peer.dir, { recursive: true, force: true });
  }
});

function cameraFreeClientSource() {
  let source = fs.readFileSync(CAMERA_FREE, 'utf8');
  const vendorStart = source.indexOf('const RUVLLM_PATH');
  const vendorEnd = source.indexOf('// ---------------------------------------------------------------------------\n// CLI argument parsing');
  assert.ok(vendorStart > 0 && vendorEnd > vendorStart, 'vendor require block not found');
  source = `${source.slice(0, vendorStart)}const ContrastiveTrainer = class {};\n${source.slice(vendorEnd)}`;
  source = source.replace(
    `if (!args.data) {\n  console.error('Usage: node scripts/train-camera-free.js --data <path-to-csi-jsonl> [--seed-url URL] [--output dir]');\n  process.exit(1);\n}\n`,
    '',
  );
  source = source.replace(
    `// Run\nmain().catch(err => {\n  console.error('Camera-free training pipeline failed:', err);\n  process.exit(1);\n});\n`,
    'module.exports = { SeedClient };\n',
  );
  const classStart = source.indexOf('class SeedClient');
  const classEnd = source.indexOf('// ---------------------------------------------------------------------------\n// Data loading');
  const original = fs.readFileSync(CAMERA_FREE, 'utf8');
  const originalClass = original.slice(original.indexOf('class SeedClient'), original.indexOf('// ---------------------------------------------------------------------------\n// Data loading'));
  const loadedClass = source.slice(classStart, classEnd);
  assert.equal(loadedClass, originalClass, 'SeedClient source was rewritten');
  return source;
}

function writeCameraFreeLoader(dir) {
  const clientPath = path.join(dir, 'camera-free-client.js');
  const loaderPath = path.join(dir, 'call-seed-client.js');
  fs.writeFileSync(clientPath, cameraFreeClientSource());
  fs.writeFileSync(loaderPath, `'use strict';
const { SeedClient } = require(process.env.CLIENT_MODULE);
const client = new SeedClient(process.env.SEED_URL, process.env.${TOKEN_ENV});
const ops = {
  probe: () => client.probe(),
  stream: () => client.streamSensors(100),
  query: () => client.queryStore([0.1, 0.2], 1),
  recompute: () => client.recomputeBoundary(),
  embedding: () => client.getEmbedding(),
  sensors: () => client.getSensors(),
  boundary: () => client.getBoundary(),
  coherence: () => client.getCoherence(),
  drift: () => client.getDrift(),
  cognitive: () => client.getCognitiveSnapshot(),
};
const op = ops[process.env.SEED_OP];
if (!op) {
  console.error('unknown op');
  process.exit(2);
}
op().then(() => process.exit(0)).catch((err) => {
  console.error(err && err.message ? err.message : String(err));
  process.exit(2);
});
`);
  return { clientPath, loaderPath };
}

async function expectOperationRejected(op) {
  const peer = await listenUntrusted();
  const { loaderPath } = writeCameraFreeLoader(peer.dir);
  const child = spawn(process.execPath, [loaderPath], {
    cwd: REPO_ROOT,
    env: {
      ...childEnv(),
      CLIENT_MODULE: path.join(peer.dir, 'camera-free-client.js'),
      SEED_URL: `https://127.0.0.1:${peer.port}`,
      SEED_OP: op,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    const outcome = await peer.waitForOutcome(10000);
    assertRejected(peer.state, outcome);
  } finally {
    child.kill('SIGTERM');
    peer.server.close();
    fs.rmSync(peer.dir, { recursive: true, force: true });
  }
}

for (const op of ['probe', 'stream', 'query', 'recompute', 'embedding', 'sensors', 'boundary', 'coherence', 'drift', 'cognitive']) {
  test(`camera-free SeedClient ${op} does not deliver the request to an untrusted peer`, async () => {
    await expectOperationRejected(op);
  });
}

test('camera-free CLI probe does not deliver the token to an untrusted peer', async () => {
  const peer = await listenUntrusted();
  const dataPath = path.join(peer.dir, 'features.csi.jsonl');
  const lines = [];
  for (let i = 0; i < 500; i += 1) {
    lines.push(JSON.stringify({
      type: 'feature',
      timestamp: i,
      node_id: 1,
      features: [0, 0, 0, 0, 0, 0, 0, 0],
      rssi: -40,
      seq: i,
    }));
  }
  fs.writeFileSync(dataPath, `${lines.join('\n')}\n`);
  const child = spawn(process.execPath, [
    '--require', PRELOAD,
    CAMERA_FREE,
    '--data', dataPath,
    '--seed-url', `https://127.0.0.1:${peer.port}`,
    '--seed-collect-sec', '0',
    '--epochs', '1',
    '--output', path.join(peer.dir, 'out'),
  ], { cwd: REPO_ROOT, env: childEnv(), stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const outcome = await peer.waitForOutcome(20000);
    assertRejected(peer.state, outcome);
  } finally {
    child.kill('SIGKILL');
    peer.server.close();
    fs.rmSync(peer.dir, { recursive: true, force: true });
  }
});

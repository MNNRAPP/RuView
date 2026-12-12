'use strict';

/**
 * Spec for Seed HTTPS clients that disable certificate verification.
 *
 * These tests fail while any of those clients will complete a TLS handshake
 * with an untrusted certificate and then send the configured bearer token
 * (and, on POST, the request body). They pass once every helper verifies the
 * certificate before sending that token.
 *
 * Run:
 *   node --test tests/security/disabled-tls-certificate-verification.test.js
 */

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { after, before, test } = require('node:test');
const { execFileSync } = require('node:child_process');

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const TOKEN_PLACEHOLDER = 'placeholder-seed-token';
const RUVLLM_DIR = path.join(
  REPO_ROOT, 'vendor', 'ruvector', 'npm', 'packages', 'ruvllm', 'src',
);
const CNN_DIR = path.join(
  REPO_ROOT, 'vendor', 'ruvector', 'npm', 'packages', 'ruvector-cnn',
);
const RUVLLM_STUBS = [
  'contrastive.js',
  'training.js',
  'lora.js',
  'sona.js',
  'export.js',
];

const createdPaths = [];

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function childEnv() {
  const env = { ...process.env };
  delete env.SEED_TOKEN;
  delete env.NODE_TLS_REJECT_UNAUTHORIZED;
  delete env.SSL_CERT_FILE;
  delete env.SSL_CERT_DIR;
  delete env.REQUESTS_CA_BUNDLE;
  delete env.CURL_CA_BUNDLE;
  return env;
}

function ensureFile(filePath, contents) {
  if (fs.existsSync(filePath)) return;
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, contents);
  createdPaths.push(filePath);
}

before(() => {
  // train-camera-free.js loads these modules before it opens a Seed socket.
  // They are not part of the TLS path. Create empty modules only when this
  // checkout does not already have the vendor tree, and delete them afterward.
  for (const name of RUVLLM_STUBS) {
    ensureFile(path.join(RUVLLM_DIR, name), "'use strict';\nmodule.exports = {};\n");
  }
  // csi-spectrogram.js reads the CNN wasm before ingest. The stand-in only
  // returns a fixed vector so the real ingestToSeed function can run.
  ensureFile(path.join(CNN_DIR, 'ruvector_cnn_wasm_bg.wasm'), '');
  ensureFile(path.join(CNN_DIR, 'ruvector_cnn_wasm.js'), `
'use strict';
class EmbedderConfig {}
class WasmCnnEmbedder {
  extract() { return new Float32Array(128); }
  cosine_similarity() { return 0; }
}
async function init() {}
module.exports = {
  default: init,
  EmbedderConfig,
  WasmCnnEmbedder,
};
`);
});

after(() => {
  for (const filePath of createdPaths.reverse()) {
    try { fs.rmSync(filePath, { force: true }); } catch (_) {}
  }
});

function makeImpostorCertificate(dir) {
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048',
    '-keyout', key, '-out', cert,
    '-days', '1', '-nodes',
    '-subj', '/CN=impostor.invalid',
    '-addext', 'subjectAltName=DNS:impostor.invalid',
  ], { stdio: 'ignore' });
  return { key, cert };
}

function startImpostor() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seed-impostor-'));
  const { key, cert } = makeImpostorCertificate(dir);
  const state = { tcp: 0, requests: [] };
  const server = https.createServer({
    key: fs.readFileSync(key),
    cert: fs.readFileSync(cert),
  }, (req, res) => {
    const entry = {
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization || '',
      body: '',
    };
    state.requests.push(entry);
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      entry.body = Buffer.concat(chunks).toString('utf8');
    });
    if (req.url && req.url.includes('/stream')) {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
      });
      res.write('data: {"temperature":1,"embedding":[0.25]}\n\n');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true,"count":1,"valid":true,"chain_length":0}');
  });
  server.on('connection', () => { state.tcp += 1; });
  server.requestTimeout = 0;
  server.headersTimeout = 0;
  server.timeout = 0;

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        state,
        baseUrl: `https://127.0.0.1:${port}`,
        close() {
          return new Promise((done) => server.close(() => done()));
        },
      });
    });
  });
}

function assertDefaultTlsRejects(port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port,
      servername: '127.0.0.1',
    }, () => {
      socket.destroy();
      reject(new Error('Node default verification accepted the impostor certificate'));
    });
    socket.setTimeout(5000, () => {
      socket.destroy();
      reject(new Error('timed out waiting for default TLS rejection'));
    });
    socket.on('error', () => resolve());
  });
}

function leakedRequests(state) {
  return state.requests.filter((req) => req.authorization.startsWith('Bearer '));
}

function assertNothingAuthenticated(state, label) {
  const leaked = leakedRequests(state);
  const summary = leaked.map((req) => `${req.method} ${req.url}`).join(', ');
  assert.equal(
    leaked.length,
    0,
    `${label}: untrusted certificate received ${leaked.length} authenticated request(s)` +
      (summary ? ` (${summary})` : ''),
  );
  const withBody = state.requests.filter((req) => req.body && req.body.length > 0);
  assert.equal(
    withBody.length,
    0,
    `${label}: untrusted certificate received ${withBody.length} request body(ies)`,
  );
}

function loadSeedClient() {
  const sourcePath = path.join(REPO_ROOT, 'scripts', 'train-camera-free.js');
  const source = fs.readFileSync(sourcePath, 'utf8');
  const start = source.indexOf('class SeedClient {');
  const end = source.indexOf('// Data loading (reused from train-ruvllm.js)');
  assert.ok(start >= 0 && end > start, 'SeedClient class not found in train-camera-free.js');
  const classSource = source.slice(start, end);
  const factory = new Function('https', `${classSource}\nreturn SeedClient;`);
  return factory(https);
}

function spawnCollected(command, args, { timeoutMs, cwd }) {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: cwd || REPO_ROOT,
      env: childEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk; });
    child.stderr.on('data', (chunk) => { output += chunk; });
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, output });
    });
  });
}

test('camera-free SeedClient helpers do not send the bearer token or body to an untrusted certificate', async () => {
  const impostor = await startImpostor();
  try {
    await assertDefaultTlsRejects(impostor.port);
    const SeedClient = loadSeedClient();
    const client = new SeedClient(impostor.baseUrl, TOKEN_PLACEHOLDER);
    await client._get('/api/v1/sensor/embedding/latest');
    await client._post('/api/v1/store/query', { embedding: [0.1, 0.2, 0.3], k: 1 });
    await client.queryStore([0.4, 0.5], 2);
    await client.recomputeBoundary();
    await client.streamSensors(200);
    assert.ok(impostor.state.tcp > 0, 'SeedClient never opened a connection');
    assertNothingAuthenticated(impostor.state, 'SeedClient');
  } finally {
    await impostor.close();
  }
});

test('camera-free training script does not send the bearer token to an untrusted Seed certificate', async () => {
  const impostor = await startImpostor();
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'camera-free-'));
  try {
    await assertDefaultTlsRejects(impostor.port);
    let child;
    const dataPath = path.join(work, 'frames.csi.jsonl');
    const lines = [];
    for (let i = 0; i < 500; i++) {
      lines.push(JSON.stringify({
        type: 'feature',
        timestamp: i / 10,
        node_id: 1,
        features: [0, 0, 0, 0, 0, 0, 0, 0],
        rssi: -40,
        seq: i,
      }));
    }
    fs.writeFileSync(dataPath, lines.join('\n'));

    child = spawn(process.execPath, [
      path.join(REPO_ROOT, 'scripts', 'train-camera-free.js'),
      '--data', dataPath,
      '--seed-url', impostor.baseUrl,
      '--seed-token', TOKEN_PLACEHOLDER,
      '--seed-collect-sec', '1',
      '--epochs', '1',
      '--output', path.join(work, 'out'),
    ], {
      cwd: REPO_ROOT,
      env: childEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk; });
    child.stderr.on('data', (chunk) => { output += chunk; });

    const started = Date.now();
    while (Date.now() - started < 60000) {
      if (leakedRequests(impostor.state).length > 0) break;
      if (output.includes('Cognitum Seed not reachable') || output.includes('Seed probe failed')) break;
      if (child.exitCode !== null) break;
      await delay(50);
    }
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await new Promise((resolve) => child.once('close', resolve));
    }

    assert.ok(
      impostor.state.tcp > 0,
      `training script never opened a TLS connection.\n${output.slice(-1500)}`,
    );
    assertNothingAuthenticated(impostor.state, 'train-camera-free.js');
  } finally {
    await impostor.close();
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('csi-spectrogram ingest does not send the bearer token or embedding to an untrusted certificate', async () => {
  const impostor = await startImpostor();
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'spectrogram-'));
  try {
    await assertDefaultTlsRejects(impostor.port);
    const iq = '00'.repeat(128);
    const dataPath = path.join(work, 'frames.csi.jsonl');
    const lines = [0, 1].map((i) => JSON.stringify({
      type: 'raw_csi',
      timestamp: i,
      node_id: 1,
      subcarriers: 64,
      iq_hex: iq,
      rssi: -40,
    }));
    fs.writeFileSync(dataPath, lines.join('\n') + '\n');

    const { output } = await spawnCollected(process.execPath, [
      path.join(REPO_ROOT, 'scripts', 'csi-spectrogram.js'),
      '--file', dataPath,
      '--window', '2',
      '--stride', '1',
      '--limit', '2',
      '--ingest',
      '--seed-url', impostor.baseUrl,
      '--seed-token', TOKEN_PLACEHOLDER,
      '--json',
    ], { timeoutMs: 20000 });

    assert.ok(
      impostor.state.tcp > 0,
      `csi-spectrogram.js never opened a TLS connection.\n${output.slice(-1500)}`,
    );
    assertNothingAuthenticated(impostor.state, 'csi-spectrogram.js');
  } finally {
    await impostor.close();
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('seed CSI bridge does not send the bearer token or vectors to an untrusted certificate', async () => {
  const impostor = await startImpostor();
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'seed-bridge-'));
  try {
    await assertDefaultTlsRejects(impostor.port);
    const driver = path.join(work, 'drive_bridge.py');
    fs.writeFileSync(driver, `
import importlib.util
import sys
spec = importlib.util.spec_from_file_location(
    "seed_csi_bridge",
    ${JSON.stringify(path.join(REPO_ROOT, 'scripts', 'seed_csi_bridge.py'))},
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
client = mod.SeedClient(${JSON.stringify(impostor.baseUrl)}, ${JSON.stringify(TOKEN_PLACEHOLDER)})
for call in (
    lambda: client.ingest([(1, [0.0, 1.0, 0.0])]),
    lambda: client.query([0.0, 1.0, 0.0], 1),
    lambda: client.compact(),
    lambda: client.verify_witness(),
):
    try:
        call()
    except Exception:
        pass
`);
    const imported = await spawnCollected('python3', [driver], { timeoutMs: 20000 });
    const cli = await spawnCollected('python3', [
      path.join(REPO_ROOT, 'scripts', 'seed_csi_bridge.py'),
      '--seed-url', impostor.baseUrl,
      '--token', TOKEN_PLACEHOLDER,
      '--compact',
    ], { timeoutMs: 20000 });

    assert.ok(
      impostor.state.tcp > 0,
      `seed_csi_bridge.py never opened a TLS connection.\n${imported.output}\n${cli.output}`,
    );
    assertNothingAuthenticated(impostor.state, 'seed_csi_bridge.py');
  } finally {
    await impostor.close();
    fs.rmSync(work, { recursive: true, force: true });
  }
});

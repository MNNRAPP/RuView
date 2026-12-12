/**
 * Security spec for the point-cloud viewer stats panel.
 *
 * The page copies `?backend=` and several splat-response strings into
 * `innerHTML`. These tests load the real `viewer.html` in Chrome and fail
 * while that markup runs or can read same-origin `/api/splats`.
 *
 * Run:
 *   node --test v2/crates/wifi-densepose-pointcloud/tests/viewer_backend_xss.test.mjs
 *
 * Sinks covered:
 *   - unreachable-backend banner (`_backendUrl`, the query value)
 *   - remote-mode badge (the same query value after splats return)
 *   - frame, weather.temperature, weather.conditions, geo.building_count,
 *     vitals.breathing_rate from the splat JSON
 *
 * Included in the splat payload but not executed by this page: skeleton
 * confidence and vitals.motion_score are multiplied and passed through
 * toFixed, so markup becomes "NaN". The `?live=1` panel assigns only the
 * fetch error, which Chrome reports as "Failed to fetch", not the query value.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const VIEWER = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src/viewer.html",
);
const SENTINEL = "ruview-splat-sentinel";
const CHROME = "/usr/local/bin/google-chrome";

const cleanSplats = {
  splats: [
    { center: [0, 0, 2], color: [0.91, 0.65, 0.2], opacity: 1, scale: [0.02, 0.02, 0.02] },
  ],
  count: 1,
  frame: 4,
  live: true,
  pipeline: {
    vitals: { breathing_rate: 13, motion_score: 0.2 },
    marker: SENTINEL,
  },
};

function markup(label) {
  return `<img src=x alt=${label} onerror="window.__hits=(window.__hits||'')+'${label} '">`;
}

const taintedSplats = {
  splats: cleanSplats.splats,
  count: 1,
  frame: markup("frame"),
  live: true,
  pipeline: {
    skeleton: { confidence: markup("confidence"), keypoints: [] },
    vitals: {
      breathing_rate: markup("breathing"),
      motion_score: markup("motion"),
    },
    weather: {
      temperature: markup("temperature"),
      conditions: markup("conditions"),
    },
    geo: { building_count: markup("buildings") },
  },
};

let server;
let port;
let chrome;
let ws;
let sessionId;
let nextId = 0;
const pending = new Map();
const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "ruview-viewer-xss-"));

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function send(method, params = {}, targetSession) {
  const id = ++nextId;
  const message = { id, method, params };
  if (targetSession) message.sessionId = targetSession;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify(message));
  });
}

function cdp(method, params = {}) {
  return send(method, params, sessionId);
}

async function evaluate(expression) {
  const result = await cdp("Runtime.evaluate", {
    expression,
    returnByValue: true,
  });
  if (result.exceptionDetails) {
    throw new Error(JSON.stringify(result.exceptionDetails));
  }
  return result.result.value;
}

function snapshotExpression() {
  return `({
    hits: window.__hits || "",
    xss: window.__xss ?? null,
    stolen: window.__stolen ?? null,
    text: document.getElementById("stats") ? document.getElementById("stats").textContent : "",
    imgs: document.images.length,
    html: document.getElementById("stats") ? document.getElementById("stats").innerHTML : ""
  })`;
}

async function openViewer(backend) {
  const url = new URL(`http://127.0.0.1:${port}/`);
  url.searchParams.set("backend", backend);
  await cdp("Page.navigate", { url: url.toString() });
  const started = Date.now();
  let renderedAt = 0;
  let last = null;
  while (Date.now() - started < 15000) {
    last = await evaluate(snapshotExpression());
    const tripped = last.xss != null || last.hits !== "" || String(last.stolen || "").includes(SENTINEL);
    if (tripped) {
      const trippedAt = Date.now();
      while (!String(last.stolen || "").includes(SENTINEL) && Date.now() - trippedAt < 2000) {
        await sleep(100);
        last = await evaluate(snapshotExpression());
      }
      return last;
    }
    if (last.text && last.text !== "Loading...") {
      if (!renderedAt) renderedAt = Date.now();
      if (Date.now() - renderedAt > 2000) return last;
    }
    await sleep(100);
  }
  assert.notEqual(last && last.text, "Loading...", "viewer stats panel never left Loading");
  return last;
}

function assertNotHtml(result, what) {
  assert.deepEqual(
    {
      scriptRan: result.xss != null || result.hits.trim() !== "",
      readSameOriginSplats: String(result.stolen || "").includes(SENTINEL),
      injectedImage: result.imgs > 0 || result.html.includes("<img"),
      fields: result.hits.trim(),
    },
    {
      scriptRan: false,
      readSameOriginSplats: false,
      injectedImage: false,
      fields: "",
    },
    what,
  );
}

before(async () => {
  const viewer = fs.readFileSync(VIEWER);
  server = http.createServer((req, res) => {
    const pathname = new URL(req.url, "http://127.0.0.1").pathname;
    if (pathname === "/" || pathname === "/index.html") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(viewer);
      return;
    }
    if (pathname.endsWith("/api/splats")) {
      const body = pathname === "/tainted/api/splats" ? taintedSplats : cleanSplats;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
      return;
    }
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = server.address().port;

  chrome = spawn(CHROME, [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--remote-debugging-port=0",
    `--user-data-dir=${userDataDir}`,
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });

  let dbgPort = 0;
  const dbgReady = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Chrome devtools port did not open")), 15000);
    chrome.stderr.on("data", (chunk) => {
      const match = String(chunk).match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (match) {
        dbgPort = Number(match[1]);
        clearTimeout(timer);
        resolve();
      }
    });
    chrome.on("exit", (code) => {
      if (!dbgPort) {
        clearTimeout(timer);
        reject(new Error(`Chrome exited before devtools was ready (${code})`));
      }
    });
  });
  await dbgReady;

  const version = await fetch(`http://127.0.0.1:${dbgPort}/json/version`).then((res) => res.json());
  ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (!message.id || !pending.has(message.id)) return;
    const waiter = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error(JSON.stringify(message.error)));
    else waiter.resolve(message.result);
  });

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const attached = await send("Target.attachToTarget", { targetId, flatten: true });
  sessionId = attached.sessionId;
  await cdp("Page.enable");
  await cdp("Runtime.enable");
});

after(async () => {
  if (ws && ws.readyState === WebSocket.OPEN) ws.close();
  if (chrome) chrome.kill();
  if (server) await new Promise((resolve) => server.close(resolve));
  fs.rmSync(userDataDir, { recursive: true, force: true });
});

describe("point cloud viewer backend markup", { concurrency: 1 }, () => {
  test("failed backend fetch does not run the query value or expose /api/splats", async () => {
    // Closed port so the splat fetch fails, then the unreachable banner
    // inserts the query value. The handler reads same-origin /api/splats.
    const backend =
      "http://127.0.0.1:1/<img src=x onerror=\"window.__xss=1;fetch('/api/splats').then(function(r){return r.text()}).then(function(t){window.__stolen=t})\">";
    const result = await openViewer(backend);
    assertNotHtml(result, "unreachable backend banner executed the query value");
  });

  test("returned splats do not run markup carried in the backend query", async () => {
    const backend = `http://127.0.0.1:${port}/ok/<img src=x onerror=window.__xss=1>`;
    const result = await openViewer(backend);
    assertNotHtml(result, "remote badge executed the query value");
  });

  test("splat response strings are not inserted as HTML", async () => {
    const backend = `http://127.0.0.1:${port}/tainted`;
    const result = await openViewer(backend);
    assert.match(result.text, /Splats: 1/);
    assertNotHtml(result, "splat JSON fields executed as HTML");
  });
});

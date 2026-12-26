'use strict';

const { fork } = require('node:child_process');
const https = require('node:https');
const { performance } = require('node:perf_hooks');
const { webcrypto } = require('node:crypto');

const TARGET = new URL(process.env.KOMAINU_TEST_TARGET || 'https://192.168.1.7');
const CLIENTS = 5;
const WORKER_TIMEOUT_MS = 180_000;

if (TARGET.hostname !== '192.168.1.7' || TARGET.protocol !== 'https:') {
  throw new Error('安全制限: テスト先は https://192.168.1.7 のみ指定できます');
}

function pinnedFetch(rawURL, options = {}) {
  const url = new URL(rawURL);
  if (url.hostname !== '192.168.1.7' || url.protocol !== 'https:') {
    return Promise.reject(new Error(`許可されていない接続先: ${url.origin}`));
  }

  return new Promise((resolve, reject) => {
    const req = https.request(url, {
      method: options.method || 'GET',
      headers: options.headers,
      // テスト用LAN機器の自己署名証明書を許容する。
      // 接続先ホストは上で192.168.1.7に固定している。
      rejectUnauthorized: false,
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        resolve(new Response(Buffer.concat(chunks), {
          status: res.statusCode || 500,
          statusText: res.statusMessage,
          headers: res.headers['content-type'] ? { 'content-type': res.headers['content-type'] } : {},
        }));
      });
    });

    req.setTimeout(15_000, () => req.destroy(new Error('HTTP request timeout')));
    req.on('error', reject);
    if (options.body !== undefined && options.body !== null) {
      const body = options.body;
      const bytes = ArrayBuffer.isView(body)
        ? Buffer.from(body.buffer, body.byteOffset, body.byteLength)
        : body instanceof ArrayBuffer ? Buffer.from(body) : Buffer.from(body);
      req.write(bytes);
    }
    req.end();
  });
}

async function runWorker(index) {
  globalThis.crypto = webcrypto;
  const { komainu } = require('../static/client.js');
  const startedAt = performance.now();
  const cpuStart = process.cpuUsage();
  let ok = false;
  let error = null;

  try {
    ok = await komainu(TARGET.origin, () => {}, pinnedFetch);
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
  }

  const cpu = process.cpuUsage(cpuStart);
  if (process.send) {
    process.send({
      type: 'result',
      index,
      ok,
      elapsedMs: Number((performance.now() - startedAt).toFixed(2)),
      cpuUserMs: Number((cpu.user / 1000).toFixed(2)),
      cpuSystemMs: Number((cpu.system / 1000).toFixed(2)),
      error,
    }, () => process.disconnect());
  }
  process.exitCode = ok ? 0 : 1;
}

function runParent() {
  const children = new Map();
  const results = new Map();
  let finished = 0;
  let timedOut = false;
  const startedAt = performance.now();

  const timer = setTimeout(() => {
    timedOut = true;
    for (const child of children.values()) child.kill('SIGTERM');
  }, WORKER_TIMEOUT_MS);

  function finishIfReady() {
    if (finished !== CLIENTS) return;
    clearTimeout(timer);
    const rows = Array.from({ length: CLIENTS }, (_, i) => results.get(i + 1) || {
      index: i + 1, ok: false, error: 'worker exited without a result',
    });
    const passed = rows.filter(row => row.ok).length;
    const summary = {
      target: TARGET.origin,
      clients: CLIENTS,
      passed,
      failed: CLIENTS - passed,
      successRate: `${passed * 100 / CLIENTS}%`,
      wallTimeMs: Number((performance.now() - startedAt).toFixed(2)),
      timedOut,
      clients_detail: rows,
    };
    console.log('\\n=== Komainu Honest Bot result ===');
    console.table(rows.map(({ index, ok, elapsedMs, cpuUserMs, cpuSystemMs, error }) => ({
      client: index, result: ok ? 'PASS' : 'FAIL', elapsedMs, cpuUserMs, cpuSystemMs, error,
    })));
    console.log(JSON.stringify(summary, null, 2));
    process.exitCode = passed === CLIENTS ? 0 : 1;
  }

  for (let i = 1; i <= CLIENTS; i++) {
    const child = fork(__filename, ['--worker', String(i)], {
      stdio: ['ignore', 'inherit', 'inherit', 'ipc'],
      env: process.env,
    });
    children.set(i, child);
    child.on('message', message => {
      if (message && message.type === 'result') results.set(i, message);
    });
    child.on('error', err => {
      results.set(i, { index: i, ok: false, error: err.message });
    });
    child.on('exit', (code, signal) => {
      if (!results.has(i)) {
        results.set(i, { index: i, ok: false, error: `exit=${code}, signal=${signal || 'none'}` });
      }
      finished++;
      finishIfReady();
    });
  }
}

if (process.argv[2] === '--worker') {
  runWorker(Number(process.argv[3])).catch(err => {
    console.error(err);
    process.exitCode = 1;
  });
} else {
  runParent();
}

'use strict';
const P = 65521;

function stream([a, b, c, d]) {
  const next = () => {
    const t = (a + b + d) >>> 0;
    d = (d + 1) >>> 0;
    a = (b ^ (b >>> 9)) >>> 0;
    b = (c + (c << 3)) >>> 0;
    c = (((c << 21) | (c >>> 11)) + t) >>> 0;
    return t;
  };
  for (let i = 0; i < 12; i++) next();
  return next;
}

function matrix(seed, n) {
  const g = stream(seed), m = new Float64Array(n * n);
  for (let i = 0; i < m.length; i++) m[i] = g() % P;
  return m;
}

function multiply(x, y, n) {
  const g = multiplySteps(x, y, n);
  let s;
  while (!(s = g.next()).done);
  return s.value;
}

// 16行ごとに中断できる行列積(計算中も生存通知を送るため)。
function* multiplySteps(x, y, n) {
  const A = matrix(x, n), B = matrix(y, n), C = new Uint16Array(n * n), row = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    row.fill(0);
    for (let k = 0; k < n; k++) {
      const a = A[i * n + k];
      for (let j = 0; j < n; j++) row[j] += a * B[k * n + j];
    }
    for (let j = 0; j < n; j++) C[i * n + j] = row[j] % P;
    if (i % 16 === 15) yield;
  }
  return C;
}

// M v mod P
function mv(M, v, n) {
  const out = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    let s = 0;
    for (let j = 0; j < n; j++) s += M[i * n + j] * v[j];
    out[i] = s % P;
  }
  return out;
}

function freivalds(x, y, C, n) {
  if (C.length !== n * n) return false;
  const X = matrix(x, n), Y = matrix(y, n);
  for (let round = 0; round < 2; round++) {
    const r = Float64Array.from(crypto.getRandomValues(new Uint32Array(n)), v => v % P);
    const left = mv(X, mv(Y, r, n), n), right = mv(C, r, n);
    if (left.some((v, i) => v !== right[i])) return false;
  }
  return true;
}

// 通信と計算の本体。全端末がリトルエンディアンである前提。
async function komainu(base, report, fetcher = fetch) {
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const call = async (path, opt) => {
    const res = await fetcher(base + '/_komainu/' + path, opt);
    if (!res.ok && res.status !== 409) throw new Error('HTTP ' + res.status);
    return res;
  };
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const { id } = await (await call('join' + (typeof location === 'undefined' ? '' : location.search), { method: 'POST' })).json();
      report({ id, step: 0, text: 'ほかの訪問者を待っています。集まらなければ一人で進めます。' });
      for (;;) {
        const t = await (await call('poll?id=' + id)).json();
        if (t.state === 'ok') { report({ step: 3, done: true, text: 'ページを開きます。' }); return true; }
        if (t.state === 'fail' || t.state === 'retry') break;
        if (t.state === 'compute') {
          report({ step: 1, text: t.leader ? '計算しています。今回はあなたが確認役です。' : '計算しています。' });
          const job = multiplySteps(t.x, t.y, t.n);
          let step, last = Date.now(), rows = 0;
          while (!(step = job.next()).done) {
            report({ ratio: (rows += 16) / t.n });
            if (Date.now() - last > 2000) { await call('poll?id=' + id); last = Date.now(); }
          }
          await call('result?id=' + id, { method: 'POST', body: step.value });
        } else if (t.state === 'verify') {
          report({ step: 2, text: '組になった人の計算結果を確かめています。' });
          const verdict = [];
          for (const e of t.entries) {
            const res = await call(`entry?id=${id}&slot=${e.slot}`);
            if (!res.ok) break;
            verdict[e.slot] = freivalds(e.x, e.y, new Uint16Array(await res.arrayBuffer()), t.n);
          }
          await call('verdict?id=' + id, { method: 'POST', body: JSON.stringify(verdict) });
        } else {
          if (t.state === 'pending') report({ step: 2, text: '結果の確認を待っています。' });
          await sleep(500);
        }
      }
    } catch (e) {
      report({ step: 0, text: '通信できませんでした。自動で再試行します。' });
    }
    await sleep(2000);
  }
  report({ failed: true, text: '少し時間をおいて、もう一度お試しください。' });
  return false;
}

if (typeof module !== 'undefined') module.exports = { komainu, multiply, freivalds };
else komainu('', m => postMessage(m));

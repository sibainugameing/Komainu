// 実サーバーに対し、ブラウザと同じ client.js を複数同時に実行する。
// 使い方: node e2e.js http://127.0.0.1:8080 人数
const { komainu } = require('./static/client.js');
const base = process.argv[2] || 'http://127.0.0.1:8080';
const users = Number(process.argv[3] || 4);
const ua = { 'User-Agent': 'e2e' };

async function user() {
  let cookie = '';
  const before = await fetch(base + '/', { headers: ua });
  const ok = await komainu(base, () => {}, async (url, opt = {}) => {
    const res = await fetch(url, { ...opt, headers: ua });
    cookie = res.headers.get('set-cookie')?.split(';')[0] || cookie;
    return res;
  });
  const after = await fetch(base + '/', { headers: { ...ua, Cookie: cookie } });
  return ok && before.status === 403 && after.status !== 403;
}

Promise.all(Array.from({ length: users }, user)).then(r => {
  console.log(`${r.filter(Boolean).length}/${users} passed`);
  process.exit(r.every(Boolean) ? 0 : 1);
});

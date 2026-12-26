#!/bin/sh
# Nginx(TLS) -> Komainu -> 後段 のリダイレクトと管理ポート非公開を確認する。要 nginx, openssl, node, python3
set -e
cd "$(dirname "$0")"
D=$(mktemp -d)
trap 'kill $B $K 2>/dev/null; nginx -c $D/n.conf -p $D -s stop 2>/dev/null; rm -rf $D' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout $D/key -out $D/crt 2>/dev/null
sed -e "s/listen 443/listen 8443/;s/listen \[::\]:443 ssl;//;s#/etc/ssl/example.com.crt#$D/crt#;s#/etc/ssl/example.com.key#$D/key#" deploy/nginx.conf > $D/site.conf
echo "pid $D/pid; error_log $D/err; events {} http { access_log off; include $D/site.conf; }" > $D/n.conf
cat > $D/be.py <<'PY'
from http.server import *
class H(BaseHTTPRequestHandler):
    def do_GET(s):
        R={'/go':(302,'http://127.0.0.1:3000/next'),'/enc':(301,'http://localhost:3000/a%2Fb%20c?q=%2F'),
           '/rel':(307,'/r%2Fs'),'/proto':(308,'//127.0.0.1:3000/p'),'/ext':(303,'https://other.example/a%2Fb')}
        code,loc=R.get(s.path,(200,None))
        s.send_response(code)
        if loc:
            s.send_header('Location',loc)
            s.send_header('Set-Cookie','a=1; Domain=127.0.0.1; Path=/sub; HttpOnly')
        s.send_header('Content-Length',str(len(s.path))); s.end_headers(); s.wfile.write(s.path.encode())
    def log_message(*a): pass
ThreadingHTTPServer(('127.0.0.1',3000),H).serve_forever()
PY
go build -o $D/km .
python3 $D/be.py & B=$!
$D/km -listen 127.0.0.1:8080 -trusted 127.0.0.1/32 -key-file $D/k 2>$D/km.log & K=$!
nginx -c $D/n.conf -p $D
sleep 1
NODE_TLS_REJECT_UNAUTHORIZED=0 node - <<'JS'
const { komainu } = require('./static/client.js');
const base = 'https://localhost:8443', ua = { 'User-Agent': 'e2e' };
(async () => {
  let set = '';
  await komainu(base, () => {}, async (u, o = {}) => {
    const r = await fetch(u, { ...o, headers: ua });
    set = r.headers.get('set-cookie') || set;
    return r;
  });
  if (!/; Secure/.test(set)) throw new Error('Secure がない');
  const h = { ...ua, Cookie: set.split(';')[0] };
  const want = { '/go': [302, base + '/next'], '/enc': [301, base + '/a%2Fb%20c?q=%2F'], '/rel': [307, '/r%2Fs'],
    '/proto': [308, base + '/p'], '/ext': [303, 'https://other.example/a%2Fb'] };
  for (const [path, [code, loc]] of Object.entries(want)) {
    const r = await fetch(base + path, { redirect: 'manual', headers: h });
    const got = [r.status, r.headers.get('location'), r.headers.get('set-cookie')];
    console.log(path, JSON.stringify(got));
    if (got[0] !== code || got[1] !== loc || got[2] !== 'a=1; Path=/sub; HttpOnly') process.exit(1);
  }
  const echo = await (await fetch(base + '/echo/a%2Fb', { headers: h })).text();
  if (echo !== '/echo/a%2Fb') throw new Error('リクエストのエンコードが変化: ' + echo);
})().catch(e => { console.error(e); process.exit(1); });
JS
for ip in $(hostname -I); do
  if curl -s -m 2 http://$ip:9090/metrics >/dev/null; then echo "NG: 管理ポートが $ip で公開"; exit 1; fi
done
if $D/km -metrics 0.0.0.0:9091 2>/dev/null; then echo "NG: トークンなしで外部公開できた"; exit 1; fi
echo OK

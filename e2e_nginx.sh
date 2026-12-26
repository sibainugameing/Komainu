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
        s.send_response(302 if s.path=='/go' else 200)
        if s.path=='/go':
            s.send_header('Location','http://127.0.0.1:3000/next'); s.send_header('Set-Cookie','a=1; Domain=127.0.0.1; Path=/')
        s.end_headers()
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
  const r = await fetch(base + '/go', { redirect: 'manual', headers: { ...ua, Cookie: set.split(';')[0] } });
  const got = [r.status, r.headers.get('location'), r.headers.get('set-cookie'), /; Secure/.test(set)];
  console.log(JSON.stringify(got));
  if (got[0] !== 302 || got[1] !== base + '/next' || /Domain/.test(got[2]) || !got[3]) process.exit(1);
})();
JS
for ip in $(hostname -I); do
  if curl -s -m 2 http://$ip:9090/metrics >/dev/null; then echo "NG: 管理ポートが $ip で公開"; exit 1; fi
done
if $D/km -metrics 0.0.0.0:9091 2>/dev/null; then echo "NG: トークンなしで外部公開できた"; exit 1; fi
echo OK

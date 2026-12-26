#!/bin/sh
# 100人同時 x 3回。回数制限は試験用に緩めている。要 node, python3
set -e
cd "$(dirname "$0")"
D=$(mktemp -d)
trap 'kill $B $K 2>/dev/null; rm -rf $D' EXIT
go build -o $D/km .
python3 -m http.server 3000 -b 127.0.0.1 -d $D >/dev/null 2>&1 & B=$!
$D/km -key-file $D/k -distinct-ip=false -max-per-ip 500 -rate 100000 2>/dev/null & K=$!
sleep 1
for i in 1 2 3; do
  s=$(date +%s%N)
  node e2e.js http://127.0.0.1:8080 100
  echo "run $i: $(( ($(date +%s%N) - s) / 1000000 )) ms"
done
curl -s 127.0.0.1:9090

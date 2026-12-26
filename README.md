# Komainu
グループ計算・リーダー検証方式の Bot 防御リバースプロキシ(Go 1.22+、外部依存なし、AIは任意・既定で無効)。

## 起動
    go build -trimpath -o komainu .
    ./komainu -target http://127.0.0.1:3000 -listen :8080

バイナリはGitに含めず、更新のたびに再ビルドする。

| オプション | 内容(既定値) |
|---|---|
| -target / -listen / -metrics | 後段 / 公開(:8080) / 管理(127.0.0.1:9090) |
| -key-file | 署名鍵。失効リストは同名 + .revoked (komainu.key) |
| -trusted | 信頼する前段プロキシのCIDR、カンマ区切り(なし) |
| -policy | ルールのJSON(なし) |
| -wait / -task | グループ成立待ち(3s) / 計算期限(90s) |
| -audit | 承認結果の監査率(0.5) |
| -n -n3 -n4 -n5 | 行列サイズ(256) |
| -pair / -group / -distinct-ip | 2人組(false) / グループ方式(true) / サブネット分散(true) |
| -rate / -max-per-ip / -max-queue / -max-mem | 毎秒API回数(50) / 同時認証数(20) / 待機列(1000) / メモリ目安MB(512) |

## 仕組み
1. 待機列から3〜5人を選び、リーダーをランダムに決める。
2. 各自が固有の行列積を計算し、リーダーが Freivalds 法で検証する。
3. リーダーの分は Komainu が必ず検証する。偽の結果を1件混ぜ、否認は全件、承認は最低1件+監査率で再検証する。
4. 違反履歴があるIPは単独検証。リーダー不正の後10分間は監査率100%。離脱・期限切れは直接検証に切り替える。

## グループ編成の制限
既定では **IPv4は /24、IPv6は /64** が同じ利用者を同じグループにしない(同一IPだけではない)。
- 学校・社内・携帯回線(CGNAT)では無関係な利用者も同じ扱いになる。
- 別のサブネットが集まらなければ、最大で -wait 待ってから直接検証になり、サーバー負荷の削減効果も下がる。
- 多数のサブネットを持つ攻撃者の結託は防げない。
- 1台でグループを試すときは -distinct-ip=false。

## 前段プロキシとTLS
Komainu 自体はHTTPで待ち受ける。TLSは Nginx などで終端する(`deploy/nginx.conf`)。
`-trusted` に指定した接続元からのみ X-Forwarded-For / X-Forwarded-Proto を採用する。前段は両方を必ず設定すること。
指定しないと全員が前段のIPに見え、グループが成立せず、制限も全員で共有される。

レスポンスの Location / Content-Location の内部アドレスと、後段(またはその親ドメイン)向けの Cookie Domain を書き換える。
本文内のURLは書き換えないので、後段アプリ側で公開URLを設定する。

## ポリシー
上から順に評価する。action は ALLOW / GROUP / DIRECT / DENY。path はパス区切り単位で一致する。

    [{"action":"DIRECT","path":"/admin"},
     {"action":"DENY","ua":"(?i)badbot"},
     {"action":"ALLOW","ua":"Googlebot","cidr":["192.0.2.0/24"]}]

上の 192.0.2.0/24 は例示用。UA・ヘッダー条件の ALLOW には cidr が必須で、クローラーは公式に公開されたIP範囲を指定する。

## 管理ポート
/healthz /readyz /metrics(Prometheus形式)。/ はJSON統計。
外部公開には KOMAINU_ADMIN_TOKEN(16文字以上)が必須。通信は暗号化されないためSSHトンネル等を使う。
失効(ID は認証Cookieの3番目の値):

    curl -X POST -H 'X-Komainu-Admin: 1' '127.0.0.1:9090/revoke?id=ID'

## テスト
    go test ./...
    go test -race ./...
    ./e2e_nginx.sh   # 要 nginx openssl node python3 curl
    ./loadtest.sh    # 100人同時 x 3回

## 限界
- ハッシュPoWより検証負荷が小さいとは言えない(結果の転送 2n² バイトと監査がある)。
- 監査外の結託や、一部だけ調べるリーダーは通る可能性がある。
- 状態はメモリ内(単一インスタンス)。Botのコストを上げる防御で、完全な遮断はできない。

## 負荷試験の記録(2026-12-26、開発用コンテナ、クライアントも同じマシン)

    100/100 passed
    run 1: 3441 ms
    100/100 passed
    run 2: 4518 ms
    100/100 passed
    run 3: 4390 ms
    {"avg_verify_ms":0.30595000523560206,"counters":{"Verifications":191,"Delegated":109,"Direct":1,"Groups":77,"Dissolved":0,"LeaderFaults":0,"Tokens":300,"VerifyNanos":58436451},"estimated_saved_ms":33.34855057068062,"verify_total_ms":58.436451}

## 設定ファイルとAI(任意)
    cp komainu.example.json komainu.json   # 編集する
    ./komainu -config komainu.json -check-config
    ./komainu -config komainu.json -target http://127.0.0.1:3000

- 設定の変更は**すべて再起動が必要**。再起動なしで反映されるのはAIのモデルファイルだけ。
- 評価順: レート制限 → priority順のクローラー/ルール(最初の一致) → AI(DENY/ALLOW以外を厳しくする)。
- クローラー拒否はUAの自己申告に基づくため、偽装は防げない。一覧は例なので各社の公開情報で更新する。
- AIは既定で無効。有効時も strength が monitor なら記録のみ。段階は下の「AIの判定と一時拒否」を参照。

    pip install -r ai/requirements.txt
    python3 ai/engine.py serve --model model.joblib        # 127.0.0.1:9100
    python3 ai/engine.py label logs/ai-日付.jsonl ID normal >> data.jsonl  # 誤検知は normal、攻撃は attack
    python3 ai/engine.py evaluate data.jsonl --model model.joblib        # 学習に使っていないデータで評価
    python3 ai/engine.py train data.jsonl -o model.joblib               # 自動で再読込
    python3 ai/engine.py bench

Go→PythonはローカルHTTPで2秒ごとに非同期で送るため、応答待ちはリクエストに影響しない。停止・タイムアウト時は新しい判定がなくなり(古い判定は1分で失効)、Go単独で動く。プロセスの再起動は systemd 等で行う。
**注意:** 初期モデルは合成データ製で精度は未検証。まず monitor で実データを集めること。学習データに攻撃を混ぜない。model.joblib は読み込み時にコードを実行できる形式なので、自分で作ったものだけを使う。

## インストールと更新(systemd)
    go build -trimpath -o komainu . && sudo install komainu /usr/local/bin/
    sudo mkdir -p /etc/komainu /opt/komainu && sudo cp -r ai /opt/komainu/
    sudo komainu -init-config /etc/komainu/komainu.json && sudo chmod 644 /etc/komainu/komainu.json
    sudo cp deploy/*.service /etc/systemd/system/ && sudo systemctl daemon-reload
    sudo systemctl enable --now komainu      # AIも使う場合は komainu-ai も
更新は再ビルド → install → `systemctl restart komainu`。log_dir は相対パス(logs)のままにする。AIのPython依存はシステムの python3 に入れる。

## 現在の既定値と認証画面
行列サイズ256・監査率0.5・計算期限90秒。全件監査は `-audit 1`。
認証画面の柴犬は抽選(見た目のみ): 赤柴63% / 桜20% / 黒柴10% / 黄金4% / サイバー2% / 虹1%。
合成データのAIモデルは拒否せず、単独検証までにする。
15秒間通知のない利用者は、期限を待たずにグループから外す。

## AIの判定と一時拒否(上の古いAI説明より優先)
- GoとAIのBot度(0〜100)を Go6:AI4 で統合。評価合格モデルでAIが override_score 以上ならAIを採用する。
- low: 70以上で単独検証。medium: 50以上で単独検証、70以上は遅延も。high: 80以上で隔離(組に入れず重い課題)、AIと統合値が override_score 以上で一時拒否。monitor は記録のみ。
- 拒否は block_seconds(最大1時間)で自動解除、延長なし、解除後は同じ時間だけ再拒否しない。永久拒否はない。状態は再起動で消える。
- 一覧 `curl 127.0.0.1:9090/blocks`、解除 `curl -X POST -H 'X-Komainu-Admin: 1' '127.0.0.1:9090/unblock?id=ID'`。履歴は log_dir の block-*.jsonl。
- 拒否権限: `train train.jsonl` の後、**別に集めた実通信データ**で `evaluate eval.jsonl`(正常100件・攻撃20件以上、誤検知率1%以下、検出率50%以上で合格)。
- 可視化: `python3 ai/engine.py report data.jsonl --logs 'logs/ai-*.jsonl' -o report.html`
- block_mode decoy は誤検知した利用者にも偽ページが出るので注意。

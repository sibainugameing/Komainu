=== Komainu ===
Requires at least: 5.8
Requires PHP: 7.4
Stable tag: 0.1.0
License: MIT

Komainu(Go製のBot防御リバースプロキシ)をWordPressの管理画面から確認・設定するためのプラグイン。

== 重要 ==
プラグイン単体ではBotを防ぎません。Komainu本体を動かせるサーバー(VPSなど)が必要で、一般的な共有レンタルサーバーでは使えません。

== 構成 ==
訪問者 -> Nginx/Caddy(HTTPS, 443) -> Komainu(127.0.0.1:8080) -> WordPress(127.0.0.1:8081)

== 導入 ==
1. WordPressのWebサーバーを 127.0.0.1:8081 で待ち受けるようにする。
2. このフォルダを wp-content/plugins/komainu に置いて有効化する。
3. 設定 > Komainu で保存し、komainu.json をダウンロードする。
4. komainu -config komainu.json -check-config で確認する。
5. komainu -config komainu.json -target http://127.0.0.1:8081 -trusted 127.0.0.1/32 で起動する。

== 注意 ==
* 素通しにしたパス(REST API、フィード、admin-ajax.php)はBot確認を受けません。
* パスで判定するため、?rest_route= や ?feed= 形式のURLは素通しになりません。
* 決済やWebhookなど、外部サービスが呼ぶURLは ALLOW ルールを追加してください。
* 管理APIを別のサーバーに置く場合、通信は暗号化されないためSSHトンネル等を使ってください。
* トークンは wp-config.php の定数 KOMAINU_ADMIN_TOKEN でも指定できます。

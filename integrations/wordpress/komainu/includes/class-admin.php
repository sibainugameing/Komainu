<?php
defined('ABSPATH') || exit;

class Komainu_Admin
{
    public static function init()
    {
        add_action('admin_menu', function () {
            $hook = add_options_page('Komainu', 'Komainu', 'manage_options', 'komainu', [self::class, 'page']);
            add_action('admin_enqueue_scripts', function ($current) use ($hook) {
                if ($current === $hook) {
                    wp_enqueue_style('komainu', plugins_url('assets/admin.css', dirname(__DIR__) . '/komainu.php'), [], '0.1.0');
                }
            });
        });
        add_action('admin_init', function () {
            register_setting('komainu', Komainu_Settings::OPTION, ['sanitize_callback' => [Komainu_Settings::class, 'sanitize']]);
        });
        add_action('admin_post_komainu_download', [self::class, 'download']);
        add_action('admin_post_komainu_unblock', [self::class, 'unblock']);
    }

    private static function guard($action)
    {
        if (!current_user_can('manage_options')) {
            wp_die('権限がありません', 403);
        }
        check_admin_referer($action);
    }

    public static function download()
    {
        self::guard('komainu_download');
        nocache_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="komainu.json"');
        echo wp_json_encode(Komainu_Settings::config(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        exit;
    }

    public static function unblock()
    {
        self::guard('komainu_unblock');
        $id = sanitize_text_field(wp_unslash($_POST['id'] ?? ''));
        $res = Komainu_API::unblock($id);
        wp_safe_redirect(add_query_arg('unblocked', is_wp_error($res) ? '0' : '1', admin_url('options-general.php?page=komainu')));
        exit;
    }

    private static function status()
    {
        $stats = Komainu_API::stats();
        if (is_wp_error($stats)) {
            echo '<p class="komainu-ng">接続できません: ' . esc_html($stats->get_error_message()) . '</p>';
            return;
        }
        echo '<p class="komainu-ok">接続中。後段サイト: ' . (Komainu_API::ready() ? '応答あり' : '応答なし') . '</p><table class="widefat striped komainu-table">';
        foreach (['Tokens' => '認証した数', 'Groups' => 'グループ数', 'Direct' => '単独検証', 'LeaderFaults' => 'リーダー不正'] as $key => $label) {
            echo '<tr><th>' . esc_html($label) . '</th><td>' . (int) ($stats['counters'][$key] ?? 0) . '</td></tr>';
        }
        echo '</table><h2>一時拒否中</h2>';
        $blocks = Komainu_API::blocks();
        if (is_wp_error($blocks) || !$blocks) {
            echo '<p>' . (is_wp_error($blocks) ? '一覧を取得できません。' : 'ありません。') . '</p>';
            return;
        }
        echo '<table class="widefat striped komainu-table">';
        foreach ($blocks as $id => $until) {
            echo '<tr><td><code>' . esc_html($id) . '</code></td><td>' . esc_html(wp_date('Y-m-d H:i:s', (int) $until)) . ' まで</td><td>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="komainu_unblock">';
            echo '<input type="hidden" name="id" value="' . esc_attr($id) . '">';
            wp_nonce_field('komainu_unblock');
            echo '<button class="button">解除</button></form></td></tr>';
        }
        echo '</table>';
    }

    public static function page()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $o = Komainu_Settings::get();
        $name = function ($k) {
            return esc_attr(Komainu_Settings::OPTION . "[$k]");
        };
        echo '<div class="wrap"><h1>Komainu</h1><h2>状態</h2>';
        self::status();
        echo '<h2>設定</h2><form method="post" action="options.php">';
        settings_fields('komainu');
        echo '<table class="form-table">';
        $row = function ($label, $html) {
            echo '<tr><th>' . esc_html($label) . '</th><td>' . $html . '</td></tr>'; // $html は呼び出し側でエスケープ済み
        };
        $input = function ($k, $type) use ($o, $name) {
            return '<input class="regular-text" type="' . $type . '" name="' . $name($k) . '" value="' . esc_attr($o[$k]) . '">';
        };
        $area = function ($k) use ($o, $name) {
            return '<textarea rows="3" class="large-text" name="' . $name($k) . '">' . esc_textarea($o[$k]) . '</textarea>';
        };
        $check = function ($k) use ($o, $name) {
            return '<input type="checkbox" value="1" name="' . $name($k) . '"' . checked($o[$k], 1, false) . '>';
        };
        $row('管理APIのURL', $input('admin_url', 'url'));
        $row('管理トークン', '<input type="password" autocomplete="new-password" name="' . $name('token') . '" placeholder="' . ($o['token'] === '' ? '未設定' : '設定済み(変更時だけ入力)') . '"> <label><input type="checkbox" value="1" name="' . $name('clear_token') . '">削除</label>');
        $row('KomainuのIP', $area('proxies'));
        $row('このサーバーのIP(素通し)', $area('server_ips'));
        $row('拒否するクローラー(1行に1つ)', $area('deny_crawlers'));
        $row('REST APIを素通し', $check('allow_rest'));
        $row('フィードを素通し', $check('allow_feed'));
        $row('XML-RPCを拒否', $check('deny_xmlrpc'));
        $row('ログイン画面を強化', $check('protect_login'));
        $row('ログインの毎分上限', $input('login_limit', 'number'));
        $row('AI判定を使う', $check('ai_enabled'));
        $options = '';
        foreach (['monitor', 'low', 'medium', 'high'] as $s) {
            $options .= '<option' . selected($o['ai_strength'], $s, false) . '>' . $s . '</option>';
        }
        $row('AIの強度', '<select name="' . $name('ai_strength') . '">' . $options . '</select>');
        $row('一時拒否の秒数', $input('block_seconds', 'number'));
        echo '</table>';
        submit_button();
        echo '</form><h2>設定ファイル</h2><p>保存後にダウンロードし、Komainu に <code>-config komainu.json</code> で指定して再起動してください。</p>';
        echo '<a class="button button-primary" href="' . esc_url(wp_nonce_url(admin_url('admin-post.php?action=komainu_download'), 'komainu_download')) . '">komainu.json をダウンロード</a></div>';
    }
}

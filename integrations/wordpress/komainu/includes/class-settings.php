<?php
defined('ABSPATH') || exit;

class Komainu_Settings
{
    const OPTION = 'komainu_settings';

    public static function defaults()
    {
        return [
            'admin_url' => 'http://127.0.0.1:9090', 'token' => '', 'proxies' => "127.0.0.1\n::1",
            'server_ips' => '', 'deny_crawlers' => '', 'allow_rest' => 1, 'allow_feed' => 1, 'deny_xmlrpc' => 1,
            'protect_login' => 1, 'login_limit' => 10, 'ai_enabled' => 0, 'ai_strength' => 'monitor', 'block_seconds' => 300,
        ];
    }

    public static function get()
    {
        return array_merge(self::defaults(), (array) get_option(self::OPTION, []));
    }

    public static function lines($text)
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\r\n,]+/', (string) $text)), 'strlen'));
    }

    public static function is_ip_or_cidr($v)
    {
        [$ip, $bits] = array_pad(explode('/', $v, 2), 2, null);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        $max = strpos($ip, ':') === false ? 32 : 128;
        return $bits === null || (ctype_digit($bits) && (int) $bits <= $max);
    }

    public static function sanitize($in)
    {
        $old = self::get();
        $out = self::defaults();
        $url = esc_url_raw(trim($in['admin_url'] ?? ''), ['http', 'https']);
        $out['admin_url'] = $url !== '' ? rtrim($url, '/') : $old['admin_url'];
        // 空欄なら保存済みのトークンを維持する(画面には出さない)
        $token = trim($in['token'] ?? '');
        $out['token'] = !empty($in['clear_token']) ? '' : ($token !== '' ? sanitize_text_field($token) : $old['token']);
        $out['proxies'] = implode("\n", array_filter(self::lines($in['proxies'] ?? ''), function ($v) {
            return (bool) filter_var($v, FILTER_VALIDATE_IP);
        }));
        $out['server_ips'] = implode("\n", array_filter(self::lines($in['server_ips'] ?? ''), [self::class, 'is_ip_or_cidr']));
        $out['deny_crawlers'] = implode("\n", self::lines(sanitize_textarea_field($in['deny_crawlers'] ?? '')));
        foreach (['allow_rest', 'allow_feed', 'deny_xmlrpc', 'protect_login', 'ai_enabled'] as $k) {
            $out[$k] = empty($in[$k]) ? 0 : 1;
        }
        $out['login_limit'] = max(1, min(1000, (int) ($in['login_limit'] ?? 10)));
        $out['block_seconds'] = max(1, min(3600, (int) ($in['block_seconds'] ?? 300)));
        $s = $in['ai_strength'] ?? '';
        $out['ai_strength'] = in_array($s, ['monitor', 'low', 'medium', 'high'], true) ? $s : 'monitor';
        return $out;
    }

    /** komainu.json の内容を作る。ルールは上から順に評価される。 */
    public static function config()
    {
        $o = self::get();
        $base = rtrim((string) parse_url(home_url('/'), PHP_URL_PATH), '/');
        $rules = [];
        $add = function ($action, $path) use (&$rules, $base) {
            $rules[] = ['action' => $action, 'path' => $base . $path];
        };
        $cidr = [];
        foreach (self::lines($o['server_ips']) as $v) {
            $cidr[] = strpos($v, '/') !== false ? $v : $v . (strpos($v, ':') === false ? '/32' : '/128');
        }
        if ($cidr) { // WP自身のループバック通信(cron、サイトヘルス)
            $rules[] = ['action' => 'ALLOW', 'cidr' => $cidr];
        }
        if ($o['deny_xmlrpc']) {
            $add('DENY', '/xmlrpc.php');
        }
        $add('ALLOW', '/wp-cron.php');
        $add('ALLOW', '/wp-admin/admin-ajax.php');
        $add('ALLOW', '/wp-sitemap.xml');
        if ($o['allow_rest']) {
            $add('ALLOW', '/wp-json');
        }
        if ($o['allow_feed']) {
            $add('ALLOW', '/feed');
        }
        $limits = [];
        if ($o['protect_login']) {
            $add('DIRECT', '/wp-login.php');
            $limits[] = ['path' => $base . '/wp-login.php', 'per_minute' => (int) $o['login_limit']];
        }
        return [
            'trusted_proxies' => [],
            'priority' => ['crawlers', 'rules'],
            'crawlers' => ['deny' => self::lines($o['deny_crawlers']), 'allow' => []],
            'rules' => $rules,
            'rate_limits' => $limits,
            'ai' => [
                'enabled' => (bool) $o['ai_enabled'], 'url' => 'http://127.0.0.1:9100', 'strength' => $o['ai_strength'],
                'timeout_ms' => 500, 'log_dir' => 'logs', 'keep_days' => 14, 'block_seconds' => (int) $o['block_seconds'],
            ],
        ];
    }
}

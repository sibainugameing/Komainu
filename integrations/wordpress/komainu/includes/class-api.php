<?php
defined('ABSPATH') || exit;

/** Komainu 管理APIのクライアント。 */
class Komainu_API
{
    private static function call($path, $post = false)
    {
        $o = Komainu_Settings::get();
        $token = defined('KOMAINU_ADMIN_TOKEN') ? KOMAINU_ADMIN_TOKEN : $o['token'];
        $headers = $post ? ['X-Komainu-Admin' => '1'] : [];
        if ($token !== '') {
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        // redirection=0: トークンを別の宛先へ送らない
        $res = wp_remote_request($o['admin_url'] . $path, [
            'method' => $post ? 'POST' : 'GET', 'headers' => $headers, 'timeout' => 3, 'redirection' => 0,
        ]);
        if (is_wp_error($res)) {
            return $res;
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        if ($code !== 200) {
            return new WP_Error('komainu', 'Komainu の応答: HTTP ' . $code);
        }
        return (string) wp_remote_retrieve_body($res);
    }

    private static function json($path)
    {
        $body = self::call($path);
        if (is_wp_error($body)) {
            return $body;
        }
        $data = json_decode($body, true);
        return is_array($data) ? $data : new WP_Error('komainu', '応答を読み取れません');
    }

    public static function stats()
    {
        return self::json('/');
    }

    public static function ready()
    {
        return !is_wp_error(self::call('/readyz'));
    }

    public static function blocks()
    {
        return self::json('/blocks');
    }

    public static function unblock($id)
    {
        return self::call('/unblock?id=' . rawurlencode($id), true);
    }
}

<?php
/**
 * Plugin Name: Komainu
 * Description: Komainu(Bot防御リバースプロキシ)の状態確認と設定ファイル作成。
 * Version: 0.1.0
 * Requires PHP: 7.4
 * License: MIT
 */
defined('ABSPATH') || exit;

require __DIR__ . '/includes/class-settings.php';
require __DIR__ . '/includes/class-api.php';

// Komainu 経由の接続に限り、訪問者の実IPと HTTPS を復元する。
(function () {
    $proxies = Komainu_Settings::lines(Komainu_Settings::get()['proxies']);
    if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', $proxies, true)) {
        return;
    }
    $hops = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
    $ip = trim(end($hops));
    if (filter_var($ip, FILTER_VALIDATE_IP)) {
        $_SERVER['REMOTE_ADDR'] = $ip;
    }
    if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
        $_SERVER['HTTPS'] = 'on';
    }
})();

if (is_admin()) {
    require __DIR__ . '/includes/class-admin.php';
    Komainu_Admin::init();
}

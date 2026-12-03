<?php
// Annotated test file for php-wordpress-ajax-missing-capability-check. Deliberately vulnerable: do not run.

add_action('wp_ajax_acme_save_settings', 'acme_save_settings');
// ruleid: php-wordpress-ajax-missing-capability-check
function acme_save_settings() {
    check_ajax_referer('acme_save_settings');
    update_option('acme_color', sanitize_text_field($_POST['color']));
    wp_send_json_success();
}

// ruleid: php-wordpress-ajax-missing-capability-check
function acme_switch_theme() {
    check_admin_referer('acme_switch_theme');
    switch_theme(sanitize_key($_POST['theme']));
}
add_action('admin_post_acme_switch_theme', 'acme_switch_theme');

add_action('wp_ajax_acme_checked', 'acme_checked');
// ok: php-wordpress-ajax-missing-capability-check
function acme_checked() {
    check_ajax_referer('acme_checked');
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    update_option('acme_color', sanitize_text_field($_POST['color']));
}

add_action('wp_ajax_acme_trash', 'acme_trash');
// ok: php-wordpress-ajax-missing-capability-check
function acme_trash() {
    $id = absint($_POST['post_id']);
    if (current_user_can('delete_post', $id)) {
        wp_trash_post($id);
    }
}

// Logged-out visitors (nopriv) are a separate concern: the rule covers logged-in hooks.
add_action('wp_ajax_nopriv_acme_vote', 'acme_vote');
// ok: php-wordpress-ajax-missing-capability-check
function acme_vote() {
    update_option('acme_votes', (int) get_option('acme_votes') + 1);
}

// A user changing their own preferences needs no capability.
add_action('wp_ajax_acme_prefs', 'acme_prefs');
// ok: php-wordpress-ajax-missing-capability-check
function acme_prefs() {
    check_ajax_referer('acme_prefs');
    update_user_meta(get_current_user_id(), 'acme_layout', sanitize_key($_POST['layout']));
}

// Read-only handler.
add_action('wp_ajax_acme_stats', 'acme_stats');
// ok: php-wordpress-ajax-missing-capability-check
function acme_stats() {
    wp_send_json(get_option('acme_stats'));
}

class Acme_Ajax {
    public static function init() {
        add_action('wp_ajax_acme_activate', array(__CLASS__, 'activate'));
        add_action('wp_ajax_acme_promote', [__CLASS__, 'promote']);
        add_action('wp_ajax_acme_purge', [__CLASS__, 'purge']);
    }

    // ruleid: php-wordpress-ajax-missing-capability-check
    public static function activate() {
        check_ajax_referer('acme_activate');
        activate_plugin(sanitize_text_field($_POST['plugin']));
    }

    // ruleid: php-wordpress-ajax-missing-capability-check
    public static function promote() {
        $user = get_user_by('id', absint($_POST['user']));
        $user->set_role('editor');
    }

    // The check lives in a helper whose name says so.
    // ok: php-wordpress-ajax-missing-capability-check
    public static function purge() {
        self::ensure_permission('manage_options');
        delete_option('acme_cache');
    }
}

// ruleid: php-wordpress-ajax-missing-capability-check
add_action('wp_ajax_acme_inline', function () {
    update_option('acme_mode', sanitize_key($_POST['mode']));
});

// ---- Adversarial cases ----
add_action('wp_ajax_adv5_save_settings', 'adv5_save_settings');
// ruleid: php-wordpress-ajax-missing-capability-check
function adv5_save_settings() {
  update_option('adv5_mode', sanitize_text_field($_POST['mode']));
  wp_send_json_success();
}
add_action('wp_ajax_adv5_save_checked', 'adv5_save_checked');
// ok: php-wordpress-ajax-missing-capability-check
function adv5_save_checked() {
  check_ajax_referer('adv5_save', 'nonce');
  if (!current_user_can('manage_options')) { wp_send_json_error(null, 403); }
  update_option('adv5_mode', sanitize_text_field($_POST['mode']));
  wp_send_json_success();
}
// ruleid: php-wordpress-ajax-missing-capability-check
add_action('wp_ajax_adv5_delete_item', function () {
  wp_delete_post((int) $_POST['id'], true);
  wp_die();
});
add_action('wp_ajax_adv5_read_only', 'adv5_read_only');
// ok: php-wordpress-ajax-missing-capability-check
function adv5_read_only() {
  wp_send_json(['time' => time()]);
}

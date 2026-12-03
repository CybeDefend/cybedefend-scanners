<?php
// Annotated test file for php-wordpress-ajax-missing-nonce. Deliberately vulnerable: do not run.

add_action('wp_ajax_acme_save_settings', 'acme_save_settings');
// ruleid: php-wordpress-ajax-missing-nonce
function acme_save_settings() {
    if (!current_user_can('manage_options')) {
        wp_die();
    }
    update_option('acme_color', sanitize_text_field($_POST['color']));
    wp_send_json_success();
}

// The handler is defined before the hook that registers it.
// ruleid: php-wordpress-ajax-missing-nonce
function acme_delete_log() {
    global $wpdb;
    $wpdb->query("DELETE FROM {$wpdb->prefix}acme_log");
}
add_action('admin_post_acme_delete_log', 'acme_delete_log');

add_action('wp_ajax_acme_checked', 'acme_checked');
// ok: php-wordpress-ajax-missing-nonce
function acme_checked() {
    check_ajax_referer('acme_checked');
    update_option('acme_color', sanitize_text_field($_POST['color']));
}

add_action('admin_post_acme_form', 'acme_form');
// ok: php-wordpress-ajax-missing-nonce
function acme_form() {
    check_admin_referer('acme_form');
    delete_option('acme_cache');
}

add_action('wp_ajax_acme_verify', 'acme_verify');
// ok: php-wordpress-ajax-missing-nonce
function acme_verify() {
    if (!isset($_POST['_wpnonce']) || !wp_verify_nonce($_POST['_wpnonce'], 'acme')) {
        wp_send_json_error();
    }
    wp_delete_post((int) $_POST['post_id']);
}

// A read-only handler changes nothing: a forged request gains the attacker nothing.
add_action('wp_ajax_acme_stats', 'acme_stats');
// ok: php-wordpress-ajax-missing-nonce
function acme_stats() {
    wp_send_json(get_option('acme_stats'));
}

// Not registered on an AJAX or admin-post hook.
add_action('init', 'acme_init');
// ok: php-wordpress-ajax-missing-nonce
function acme_init() {
    update_option('acme_seen', time());
}

class Acme_Admin {
    public function __construct() {
        if (is_admin()) {
            add_action('wp_ajax_acme_reset', [$this, 'reset']);
            add_action('wp_ajax_acme_import', array($this, 'import'));
            add_action('wp_ajax_acme_export', [$this, 'export']);
        }
    }

    // ruleid: php-wordpress-ajax-missing-nonce
    public function reset() {
        delete_option('acme_settings');
        wp_send_json_success();
    }

    // ruleid: php-wordpress-ajax-missing-nonce
    public function import() {
        update_option('acme_settings', json_decode(wp_unslash($_POST['data']), true));
    }

    // ok: php-wordpress-ajax-missing-nonce
    public function export() {
        $this->verify_nonce_or_die();
        update_option('acme_last_export', time());
    }

    // ok: php-wordpress-ajax-missing-nonce
    public function unrelated() {
        update_option('acme_settings', []);
    }
}

// ruleid: php-wordpress-ajax-missing-nonce
add_action('wp_ajax_acme_inline', function () {
    update_user_meta(get_current_user_id(), 'acme_layout', sanitize_key($_POST['layout']));
});

// ok: php-wordpress-ajax-missing-nonce
add_action('wp_ajax_acme_inline_ok', function () {
    check_ajax_referer('acme_inline_ok');
    update_user_meta(get_current_user_id(), 'acme_layout', sanitize_key($_POST['layout']));
});

// ---- Adversarial cases ----
add_action('wp_ajax_adv5_save_settings', 'adv5_save_settings');
// ruleid: php-wordpress-ajax-missing-nonce
function adv5_save_settings() {
  update_option('adv5_mode', sanitize_text_field($_POST['mode']));
  wp_send_json_success();
}
add_action('wp_ajax_adv5_save_checked', 'adv5_save_checked');
// ok: php-wordpress-ajax-missing-nonce
function adv5_save_checked() {
  check_ajax_referer('adv5_save', 'nonce');
  if (!current_user_can('manage_options')) { wp_send_json_error(null, 403); }
  update_option('adv5_mode', sanitize_text_field($_POST['mode']));
  wp_send_json_success();
}
// ruleid: php-wordpress-ajax-missing-nonce
add_action('wp_ajax_adv5_delete_item', function () {
  wp_delete_post((int) $_POST['id'], true);
  wp_die();
});
add_action('wp_ajax_adv5_read_only', 'adv5_read_only');
// ok: php-wordpress-ajax-missing-nonce
function adv5_read_only() {
  wp_send_json(['time' => time()]);
}

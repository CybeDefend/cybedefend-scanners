<?php
// Annotated test file for php-wordpress-privilege-escalation. Deliberately vulnerable: do not run.

function acme_save_option() {
    // ruleid: php-wordpress-privilege-escalation
    update_option($_POST['option'], $_POST['value']);
}

function acme_save_option_keyed() {
    $name = sanitize_key(wp_unslash($_POST['name']));
    // ruleid: php-wordpress-privilege-escalation
    update_option($name, sanitize_text_field($_POST['value']));
}

function acme_default_role() {
    // ruleid: php-wordpress-privilege-escalation
    update_option('default_role', sanitize_text_field($_POST['role']));
}

function acme_user_meta() {
    // ruleid: php-wordpress-privilege-escalation
    update_user_meta(get_current_user_id(), $_POST['key'], $_POST['value']);
}

// A REST callback: the route's permission_callback is not visible here.
function acme_rest_user_meta(WP_REST_Request $request) {
    // ok: php-wordpress-privilege-escalation
    update_user_meta(get_current_user_id(), $request->get_param('key'), $request->get_param('value'));
}

// The same callback with an untyped request parameter.
function acme_rest_update_option($request) {
    $data = $request->get_json_params();
    // ok: php-wordpress-privilege-escalation
    update_option($data['name'], $data['value']);
}

class Acme_Options_Controller extends WP_REST_Controller {
    public function update_items($request) {
        foreach ($request->get_json_params() as $key => $value) {
            // ok: php-wordpress-privilege-escalation
            update_option($key, $value);
        }
    }
}

// A profile object built field by field.
function acme_save_account() {
    $user = new stdClass();
    $user->ID = get_current_user_id();
    $user->first_name = sanitize_text_field($_POST['first_name']);
    // ok: php-wordpress-privilege-escalation
    wp_update_user($user);
}

function acme_caps() {
    global $wpdb;
    // ruleid: php-wordpress-privilege-escalation
    update_user_meta(get_current_user_id(), $wpdb->prefix . 'capabilities', $_POST['caps']);
}

function acme_set_role() {
    $user = wp_get_current_user();
    // ruleid: php-wordpress-privilege-escalation
    $user->set_role($_REQUEST['role']);
}

function acme_profile() {
    // ruleid: php-wordpress-privilege-escalation
    wp_update_user(['ID' => get_current_user_id(), 'role' => $_POST['role']]);
}

function acme_register() {
    // ruleid: php-wordpress-privilege-escalation
    wp_insert_user($_POST);
}

// A capability check in the same function.
function acme_admin_role() {
    if (!current_user_can('promote_users')) {
        wp_die();
    }
    $user = get_user_by('id', absint($_POST['user']));
    // ok: php-wordpress-privilege-escalation
    $user->set_role(sanitize_key($_POST['role']));
}

function acme_admin_option() {
    if (current_user_can('manage_options')) {
        // ok: php-wordpress-privilege-escalation
        update_option('acme_' . 'mode', $_POST['mode']);
    }
}

// A fixed option name and a value that does not grant anything.
function acme_color() {
    // ok: php-wordpress-privilege-escalation
    update_option('acme_color', sanitize_hex_color($_POST['color']));
    // ok: php-wordpress-privilege-escalation
    update_user_meta(get_current_user_id(), 'acme_layout', $_POST['layout']);
}

// A role from an allowlist.
function acme_role_allowlist() {
    $role = $_POST['role'];
    if (!in_array($role, ['subscriber', 'customer'], true)) {
        return;
    }
    // ok: php-wordpress-privilege-escalation
    wp_update_user(['ID' => get_current_user_id(), 'role' => $role]);
}

// Profile fields other than the role.
function acme_display_name() {
    // ok: php-wordpress-privilege-escalation
    wp_update_user(['ID' => get_current_user_id(), 'display_name' => sanitize_text_field($_POST['name'])]);
}

// A role from the plugin's own settings.
function acme_onboard($user_id) {
    $user = new WP_User($user_id);
    // ok: php-wordpress-privilege-escalation
    $user->set_role(get_option('acme_default_role', 'subscriber'));
}

// Flows across functions (cross-file taint analysis, Opengrep 2.1).
function acme_flow_save() {
    acme_flow_write($_POST['option']);
    $name = acme_flow_same($_POST['option']);
    // ruleid: php-wordpress-privilege-escalation
    update_option($name, 'yes');
    $fixed = acme_flow_fixed($_POST['option']);
    // ok: php-wordpress-privilege-escalation
    update_option($fixed, 'yes');
    acme_flow_write_checked($_POST['option']);
}

function acme_flow_write($name) {
    // ruleid: php-wordpress-privilege-escalation
    update_option($name, 'yes');
}

function acme_flow_write_checked($name) {
    if (!current_user_can('manage_options')) {
        return;
    }
    // ok: php-wordpress-privilege-escalation
    update_option($name, 'yes');
}

function acme_flow_same($name) {
    return $name;
}

function acme_flow_fixed($name) {
    return 'acme_enabled';
}

// Admin screen script: the capability is checked at the top of the file.
if (!current_user_can('manage_sites')) {
    wp_die(__('Sorry, you are not allowed to edit this site.'), 403);
}
foreach ((array) $_POST['option'] as $key => $val) {
    // ok: php-wordpress-privilege-escalation
    update_option(wp_unslash($key), wp_unslash($val));
}

// The name keeps a fixed prefix: only the plugin's own options can be reached.
function acme_cleanup_invite() {
    $key = sanitize_key($_GET['invite']);
    // ok: php-wordpress-privilege-escalation
    delete_option('acme_invite_' . $key);
    // ok: php-wordpress-privilege-escalation
    update_option("acme_seen_$key", time());
}

// ---- Adversarial cases ----
function adv5_wp2() {
  if (!current_user_can('manage_options')) { wp_die(); }
  // ok: php-wordpress-privilege-escalation
  update_option($_POST['option'], $_POST['value']); }
function adv5_wp3() {
  // ok: php-wordpress-privilege-escalation
  update_option('acme_' . $_POST['key'], sanitize_text_field($_POST['value'])); }

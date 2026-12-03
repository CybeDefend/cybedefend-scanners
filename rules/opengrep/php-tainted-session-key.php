<?php
// Annotated test file for php-tainted-session-key. Deliberately vulnerable: do not run.

function savePreference()
{
    $key = $_GET['key'];
    // ruleid: php-tainted-session-key
    $_SESSION[$key] = $_GET['value'];
    // ruleid: php-tainted-session-key
    $_SESSION['pref_' . $_POST['name']] = true;
}

function safe()
{
    // ok: php-tainted-session-key
    $_SESSION['theme'] = $_GET['theme'];
    $key = $_GET['key'];
    if (!in_array($key, ['theme', 'lang'], true)) {
        return;
    }
    // ok: php-tainted-session-key
    $_SESSION[$key] = $_GET['value'];
    // ok: php-tainted-session-key
    $value = $_SESSION[$_GET['key']] ?? null;
    return $value;
}

// ---- Adversarial cases ----
function adv5_ss1() {
  // ruleid: php-tainted-session-key
  $_SESSION[$_GET['k']] = $_GET['v']; }

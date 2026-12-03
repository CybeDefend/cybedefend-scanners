<?php
// Annotated test file for php-tainted-unserialize. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;

function restoreCart()
{
    // ruleid: php-tainted-unserialize
    $cart = unserialize($_COOKIE['cart']);
    $state = base64_decode($_POST['state']);
    // ruleid: php-tainted-unserialize
    $obj = unserialize($state);
    // ruleid: php-tainted-unserialize
    $prefs = unserialize(urldecode($_GET['prefs']), ['allowed_classes' => true]);
    return [$cart, $obj, $prefs];
}

class ImportController
{
    public function import(Request $request)
    {
        // ruleid: php-tainted-unserialize
        return unserialize($request->getContent());
    }

    public function symfony(\Symfony\Component\HttpFoundation\Request $request)
    {
        // ruleid: php-tainted-unserialize
        return unserialize($request->cookies->get('session_data'));
    }

    public function safe(Request $request)
    {
        // ok: php-tainted-unserialize
        $a = unserialize($request->getContent(), ['allowed_classes' => false]);
        // ok: php-tainted-unserialize
        $b = unserialize($_COOKIE['cart'], ['allowed_classes' => [CartItem::class]]);
        // ok: php-tainted-unserialize
        $c = json_decode($_COOKIE['cart'], true);
        return [$a, $b, $c];
    }

    public function notRequest($cache)
    {
        // ok: php-tainted-unserialize
        return unserialize($cache->get('key'));
    }
}

// WordPress maybe_unserialize() unserializes any serialized string it receives.
function wp_restore_state()
{
    // ruleid: php-tainted-unserialize
    $state = maybe_unserialize(wp_unslash($_COOKIE['acme_state']));
    // ok: php-tainted-unserialize
    $saved = maybe_unserialize(get_option('acme_state'));
    // ok: php-tainted-unserialize
    $json = json_decode(wp_unslash($_COOKIE['acme_state']), true);
    return [$state, $saved, $json];
}

// ---- Adversarial cases ----
function adv5_u1() {
  // ruleid: php-tainted-unserialize
  $o = unserialize($_COOKIE['d']); }
function adv5_u2() {
  // ok: php-tainted-unserialize
  $o = unserialize($_COOKIE['d'], ['allowed_classes' => false]); }
function adv5_u3() {
  // ok: php-tainted-unserialize
  $o = json_decode($_COOKIE['d']); }
function adv5_u4() {
  // ruleid: php-tainted-unserialize
  $o = unserialize(base64_decode($_POST['d'])); }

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

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedUnserializeFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-unserialize
        unserialize($v);
    }
}

class TaintedUnserializeFlowController
{
    use TaintedUnserializeFlowTrait;

    private TaintedUnserializeFlowService $service;

    public function sinkInTrait()
    {
        $this->runFromTrait($_GET['value']);
    }

    public function sinkInPrivateMethod()
    {
        $this->runWith($_GET['value']);
    }

    public function valueReturnedByMethod()
    {
        $v = $this->requestedValue();
        // ruleid: php-tainted-unserialize
        unserialize($v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-unserialize
        unserialize($v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-unserialize
        unserialize($v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-unserialize
        unserialize($v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedUnserializeFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-unserialize
        unserialize($v);
    }

    private function requestedValue()
    {
        return $_GET['value'];
    }

    private function sameValue($value)
    {
        return $value;
    }

    private function fixedValue($value)
    {
        return 'fixed';
    }

    private function numericValue($value)
    {
        return (int) $value;
    }
}

class TaintedUnserializeFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-unserialize
        unserialize($v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-unserialize
        unserialize($v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-unserialize
        unserialize($v);
    }
}

function tainted_unserialize_flow_function($v)
{
    // ruleid: php-tainted-unserialize
    unserialize($v);
}

tainted_unserialize_flow_function($_POST['value']);

function unser_igbinary()
{
    // ruleid: php-tainted-unserialize
    $state = igbinary_unserialize(base64_decode($_COOKIE['state']));
    // ok: php-tainted-unserialize
    $safe = json_decode(base64_decode($_COOKIE['state']), true);
}

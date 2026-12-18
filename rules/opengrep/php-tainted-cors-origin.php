<?php
// Annotated test file for php-tainted-cors-origin. Deliberately vulnerable: do not run.

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

function api()
{
    // ruleid: php-tainted-cors-origin
    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
    header('Access-Control-Allow-Credentials: true');
}

class CorsListener
{
    public function onResponse(Request $request, Response $response)
    {
        $origin = $request->headers->get('Origin');
        // ruleid: php-tainted-cors-origin
        $response->headers->set('Access-Control-Allow-Origin', $origin);
    }

    public function laravel(\Illuminate\Http\Request $request, $response)
    {
        // ruleid: php-tainted-cors-origin
        return $response->header('Access-Control-Allow-Origin', $request->header('Origin'));
    }

    public function safe(Request $request, Response $response)
    {
        $origin = $request->headers->get('Origin');
        if (in_array($origin, ['https://app.example.com', 'https://admin.example.com'], true)) {
            // ok: php-tainted-cors-origin
            $response->headers->set('Access-Control-Allow-Origin', $origin);
        }
        // ok: php-tainted-cors-origin
        $response->headers->set('Access-Control-Allow-Origin', 'https://app.example.com');
        // ok: php-tainted-cors-origin
        $response->headers->set('X-Origin-Seen', $origin);
        // ok: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: *');
    }
}

// ---- Adversarial cases ----
function adv5_co1() {
  // ruleid: php-tainted-cors-origin
  header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']); header('Access-Control-Allow-Credentials: true'); }
function adv5_cors1() {
  $o = $_SERVER['HTTP_ORIGIN'] ?? '';
  $same = !empty($site) && $o === $site;
  // ok: php-tainted-cors-origin
  if ($same) { header("Access-Control-Allow-Origin: " . $o); } }
function adv5_cors2() {
  $o = $_SERVER['HTTP_ORIGIN'];
  // ok: php-tainted-cors-origin
  if ($o === ALLOWED_ORIGIN) { header("Access-Control-Allow-Origin: " . $o); } }
function adv5_cors3() {
  $o = $_SERVER['HTTP_ORIGIN'];
  // ruleid: php-tainted-cors-origin
  if ($o !== '') { header("Access-Control-Allow-Origin: " . $o); } }
function adv5_cors4() {
  $o = $_SERVER['HTTP_ORIGIN'];
  $same = $o === $site;
  // ruleid: php-tainted-cors-origin
  if (!$same) { header("Access-Control-Allow-Origin: " . $o); } }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedCorsOriginFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }
}

class TaintedCorsOriginFlowController
{
    use TaintedCorsOriginFlowTrait;

    private TaintedCorsOriginFlowService $service;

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
        // ruleid: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedCorsOriginFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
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

class TaintedCorsOriginFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: ' . $v);
    }
}

function tainted_cors_origin_flow_function($v)
{
    // ruleid: php-tainted-cors-origin
    header('Access-Control-Allow-Origin: ' . $v);
}

tainted_cors_origin_flow_function($_POST['value']);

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

<?php
// Annotated test file for php-tainted-ssrf. Deliberately vulnerable: do not run.

use GuzzleHttp\Client;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

function preview()
{
    $url = $_GET['url'];
    // ruleid: php-tainted-ssrf
    $ch = curl_init($url);
    $ch2 = curl_init();
    // ruleid: php-tainted-ssrf
    curl_setopt($ch2, CURLOPT_URL, 'http://' . $_POST['host'] . '/status');
    // ruleid: php-tainted-ssrf
    $headers = get_headers($url);
    // ruleid: php-tainted-ssrf
    $sock = fsockopen($_GET['host'], 80);
    return [$ch, $headers, $sock];
}

class WebhookController
{
    public function test(Request $request, Client $client)
    {
        $target = $request->input('callback_url');
        // ruleid: php-tainted-ssrf
        $client->request('POST', $target, ['json' => []]);
        // ruleid: php-tainted-ssrf
        $r = Http::get($target);
        // ruleid: php-tainted-ssrf
        $r2 = Http::withHeaders(['X-A' => 'b'])->post($request->query('url'), []);
        // ruleid: php-tainted-ssrf
        $guzzle = new Client(['base_uri' => $request->input('api')]);
        return [$r, $r2, $guzzle];
    }

    public function symfony(\Symfony\Component\HttpFoundation\Request $request, $httpClient)
    {
        // ruleid: php-tainted-ssrf
        return $httpClient->request('GET', $request->query->get('feed'))->getContent();
    }

    public function safe(Request $request, Client $client)
    {
        // ok: php-tainted-ssrf
        $a = $client->request('GET', 'https://api.example.com/users/' . urlencode($request->input('id')));
        // ok: php-tainted-ssrf
        $b = Http::get('https://api.example.com/search?q=' . $request->input('q'));
        // ok: php-tainted-ssrf
        $c = curl_init("https://api.example.com/items/{$_GET['id']}");
        // ok: php-tainted-ssrf
        $d = Http::get('https://api.example.com/search', ['q' => $request->input('q')]);
        $url = $request->input('url');
        if (!in_array(parse_url($url, PHP_URL_HOST), ['cdn.example.com', 'img.example.com'], true)) {
            abort(400);
        }
        // ok: php-tainted-ssrf
        $e = Http::get($url);
        return [$a, $b, $c, $d, $e];
    }

    public function lookalikes(\Symfony\Component\HttpFoundation\Request $request, $cache, $config)
    {
        // ok: php-tainted-ssrf
        $a = $cache->get($request->query->get('key'));
        // ok: php-tainted-ssrf
        $b = Http::get($config['endpoint']);
        // ok: php-tainted-ssrf
        $c = $request->query->get('url');
        return [$a, $b, $c];
    }
}

// WordPress HTTP API
function wp_fetch_feed(WP_REST_Request $request)
{
    $url = $request->get_param('feed');
    // ruleid: php-tainted-ssrf
    $res = wp_remote_get($url);
    // ruleid: php-tainted-ssrf
    wp_remote_post(esc_url_raw($_POST['webhook']), ['body' => ['ok' => 1]]);
    // wp_safe_remote_*() refuse local and private hosts.
    // ok: php-tainted-ssrf
    $safe = wp_safe_remote_get($url);
    // ok: php-tainted-ssrf
    wp_remote_get('https://api.example.com/feed?q=' . rawurlencode($url));
    return [$res, $safe];
}

// CodeIgniter 4 and Laminas sources
class FetchController
{
    public function preview()
    {
        // ruleid: php-tainted-ssrf
        $ch = curl_init($this->request->getVar('url'));
        // ruleid: php-tainted-ssrf
        $headers = get_headers($this->params()->fromQuery('target'));
        return [$ch, $headers];
    }
}

// ---- Adversarial cases ----
function adv5_s1() {
  // ruleid: php-tainted-ssrf
  $c = curl_init($_GET['url']); curl_exec($c); }
function adv5_s2() {
  // ruleid: php-tainted-ssrf
  $c = curl_init(); curl_setopt($c, CURLOPT_URL, $_POST['u']); curl_exec($c); }
function adv5_s4() {
  // ok: php-tainted-ssrf
  echo file_get_contents('https://api.example.com/v1/items/' . $_GET['id']); }
function adv5_s5($client) {
  // ruleid: php-tainted-ssrf
  $client->request('GET', $_GET['url']); }
function adv5_s6() {
  // ok: php-tainted-ssrf
  $host = parse_url($_GET['url'], PHP_URL_HOST); if (!in_array($host, ['a.example.com'], true)) { die(); } echo file_get_contents($_GET['url']); }
function adv5_s9() {
  // ruleid: php-tainted-ssrf
  $h = get_headers($_GET['u']); }
function adv5_ssrf1() {
  $url = $_POST['url'];
  UrlSafetyChecker::assertSafe($url);
  // ok: php-tainted-ssrf
  file_get_contents($url); }
function adv5_ssrf2() {
  $url = $_POST['url'];
  $this->validateUrl($url);
  // ok: php-tainted-ssrf
  $c = curl_init($url); }
function adv5_ssrf3() {
  $url = $_POST['url'];
  $this->logUrl($url);
  // ruleid: php-tainted-ssrf
  $c = curl_init($url); }
function adv5_scheme_test_only() {
  $p = $_GET['u'];
  // A scheme test is not a validation of the host.
  // ruleid: php-tainted-ssrf
  if ($p && preg_match('%^(https?|ftp)://%', $p)) { $c = curl_init($p); } }
function adv5_host_pattern_anchored() {
  $p = $_GET['u'];
  // ok: php-tainted-ssrf
  if ($p && preg_match('/^[a-z0-9.]+$/i', $p)) { $c = curl_init('http://' . $p); } }
function adv5_scheme_test_in_place() {
  // ruleid: php-tainted-ssrf
  if (preg_match('%^https?://%', $_GET['u'])) { $c = curl_init($_GET['u']); } }
function adv5_host_pattern_in_place() {
  // ok: php-tainted-ssrf
  if (preg_match('/^[a-z0-9.]+\z/', $_GET['u'])) { $c = curl_init('http://' . $_GET['u']); } }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedSsrfFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-ssrf
        curl_init($v);
    }
}

class TaintedSsrfFlowController
{
    use TaintedSsrfFlowTrait;

    private TaintedSsrfFlowService $service;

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
        // ruleid: php-tainted-ssrf
        curl_init($v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-ssrf
        curl_init($v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-ssrf
        curl_init($v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-ssrf
        curl_init($v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedSsrfFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-ssrf
        curl_init($v);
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

class TaintedSsrfFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-ssrf
        curl_init($v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-ssrf
        curl_init($v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-ssrf
        curl_init($v);
    }
}

function tainted_ssrf_flow_function($v)
{
    // ruleid: php-tainted-ssrf
    curl_init($v);
}

tainted_ssrf_flow_function($_POST['value']);

// A value read from the session with a request key is the session's value,
// not the request's (the key only selects an entry the server stored).
function ssrf_session_lookup_by_request_key()
{
    $key = preg_replace('![^a-z0-9.-]!i', '', $_GET['_u']);
    if (empty($_SESSION['modcssurls'][$key])) {
        exit;
    }
    $realurl = $_SESSION['modcssurls'][$key];
    // ok: php-tainted-ssrf
    $ch = curl_init($realurl);
    // ok: php-tainted-ssrf
    $ch = curl_init($_SESSION['feeds'][$_GET['feed']]);
    // ruleid: php-tainted-ssrf
    $ch = curl_init($_GET['feeds'][$_GET['feed']]);
}

// The request value only lands in the path of an address whose host is fixed.
class SsrfKeyphraseClient
{
    const KEYPHRASE_DELETE_URL = 'https://api.example.com/v1/sites/%s/keyphrases/%s';

    public function ssrfUntrack()
    {
        $id = $_POST['keyphraseID'];
        // ok: php-tainted-ssrf
        wp_remote_get(sprintf(self::KEYPHRASE_DELETE_URL, 12, $id));
        // ok: php-tainted-ssrf
        wp_remote_get(sprintf('https://api.example.com/v1/keyphrases/%s', $id));
        $path = "/openai/suggestions/$id";
        // ok: php-tainted-ssrf
        wp_remote_post($this->base_url . $path);
        // ruleid: php-tainted-ssrf
        wp_remote_get(sprintf('%s/v1/keyphrases', $id));
        // ruleid: php-tainted-ssrf
        wp_remote_get(sprintf($this->template, $id));
    }
}

// Other ways to hand a URL to an HTTP client.
function ssrf_more_clients()
{
    $url = $_GET['feed'];
    $ch = curl_init();
    // ruleid: php-tainted-ssrf
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_URL => $url]);
    // ok: php-tainted-ssrf
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_URL => 'https://api.example.com/feed', CURLOPT_USERAGENT => $_GET['ua']]);
    // ruleid: php-tainted-ssrf
    $soap = new SoapClient($_POST['wsdl']);
    // ok: php-tainted-ssrf
    $fixed = new SoapClient('https://api.example.com/service?wsdl', ['login' => $_POST['user']]);
    // ruleid: php-tainted-ssrf
    $tmp = download_url($url);
}

// A validated URL opened with a file function; the same after the resolved
// address was checked against the private ranges.
function ssrf_fetch_metadata()
{
    $url = filter_var($_GET['url'], FILTER_VALIDATE_URL);
    if (!$url) {
        exit;
    }
    // ruleid: php-tainted-ssrf
    return file_get_contents($url);
}

function ssrf_fetch_metadata_checked()
{
    $url = filter_var($_GET['url'], FILTER_VALIDATE_URL);
    $ip = gethostbyname(parse_url($url, PHP_URL_HOST));
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        exit;
    }
    // ok: php-tainted-ssrf
    $ch = curl_init($url);
    // ok: php-tainted-ssrf
    return file_get_contents($url);
}

function ssrf_local_file()
{
    // ok: php-tainted-ssrf
    return file_get_contents('/var/app/cache/' . basename($_GET['name']));
}

// A PSR-7 request handed to a client.
function ssrf_psr7_request($client, $requestFactory)
{
    $url = $_GET['endpoint'];
    // ruleid: php-tainted-ssrf
    $response = $client->sendRequest(new \GuzzleHttp\Psr7\Request('GET', $url));
    // ruleid: php-tainted-ssrf
    $request = $requestFactory->createRequest('POST', $url);
    // ok: php-tainted-ssrf
    $fixed = $client->sendRequest(new \GuzzleHttp\Psr7\Request('GET', 'https://api.example.com/status', ['X-Id' => $url]));
}

// Symfony: a URL checked by the Url constraint, then copied by the Filesystem.
class SsrfUploadFromUrl
{
    public function upload(\Symfony\Component\HttpFoundation\Request $request, $validator)
    {
        $url = $request->get('url', '');
        $violations = $validator->validate($url, new Url());
        if ($violations->count() !== 0) {
            return null;
        }
        // ruleid: php-tainted-ssrf
        $this->filesystem->copy($url, '/tmp/upload');
    }

    public function uploadChecked(\Symfony\Component\HttpFoundation\Request $request, $validator)
    {
        $url = $request->get('url', '');
        $violations = $validator->validate($url, new Url());
        if ($violations->count() !== 0) {
            return null;
        }
        UrlSafetyChecker::assertSafe($url);
        // ok: php-tainted-ssrf
        $this->filesystem->copy($url, '/tmp/upload');
    }
}

// A URL built by concatenation goes to the host its first part names.
function ssrf_concatenated_urls($client)
{
    $base = 'https://api.example.com';
    // ok: php-tainted-ssrf
    wp_remote_get($base . '/items/' . $_GET['id']);
    // ok: php-tainted-ssrf
    curl_init('https://api.example.com/items/' . $_GET['id']);
    // ruleid: php-tainted-ssrf
    wp_remote_get($_GET['server'] . '/status');
    // ruleid: php-tainted-ssrf
    curl_init('https://' . $_GET['host']);
    // ruleid: php-tainted-ssrf
    $client->get('https://' . $_GET['host'] . '/api');
}

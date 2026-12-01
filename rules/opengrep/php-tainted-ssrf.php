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

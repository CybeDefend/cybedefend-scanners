<?php
// Annotated test file for php-tls-verification-disabled. Deliberately vulnerable: do not run.

use GuzzleHttp\Client;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpClient\HttpClient;

function curlCall($url)
{
    $ch = curl_init($url);
    // ruleid: php-tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    // ruleid: php-tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        // ruleid: php-tls-verification-disabled
        CURLOPT_SSL_VERIFYPEER => false,
    ]);
    return curl_exec($ch);
}

function clients()
{
    // ruleid: php-tls-verification-disabled
    $guzzle = new Client(['base_uri' => 'https://api.example.com', 'verify' => false]);
    // ruleid: php-tls-verification-disabled
    $sf = HttpClient::create(['verify_peer' => false, 'verify_host' => false]);
    // ruleid: php-tls-verification-disabled
    $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
    // ruleid: php-tls-verification-disabled
    $r = Http::withoutVerifying()->get('https://api.example.com');
    // ruleid: php-tls-verification-disabled
    $r2 = Http::withHeaders(['A' => 'b'])->withoutVerifying()->get('https://api.example.com');
    return [$guzzle, $sf, $ctx, $r, $r2];
}

function safe($url, array $config)
{
    $ch = curl_init($url);
    // ok: php-tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    // ok: php-tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    // ok: php-tls-verification-disabled
    curl_setopt($ch, CURLOPT_CAINFO, '/etc/ssl/private-ca.pem');
    // ok: php-tls-verification-disabled
    $guzzle = new Client(['verify' => '/etc/ssl/private-ca.pem']);
    // ok: php-tls-verification-disabled
    $configured = new Client(['verify' => $config['verify_tls']]);
    // ok: php-tls-verification-disabled
    $sf = HttpClient::create(['verify_peer' => true, 'cafile' => '/etc/ssl/private-ca.pem']);
    // ok: php-tls-verification-disabled
    $ctx = stream_context_create(['ssl' => ['verify_peer' => true]]);
    // ok: php-tls-verification-disabled
    $optIn = new Client(['verify' => !$config['allow_self_signed']]);
    return [$guzzle, $configured, $sf, $ctx, $optIn];
}

// ---- Adversarial cases ----
function adv5_tls1($c) {
  // ruleid: php-tls-verification-disabled
  curl_setopt($c, CURLOPT_SSL_VERIFYPEER, 0); }
function adv5_tls2($c) {
  // ruleid: php-tls-verification-disabled
  curl_setopt_array($c, [CURLOPT_SSL_VERIFYHOST => false, CURLOPT_URL => $u]); }
function adv5_tls3() {
  // ruleid: php-tls-verification-disabled
  $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]); }
function adv5_tls4() {
  // ruleid: php-tls-verification-disabled
  $client = new \GuzzleHttp\Client(['verify' => false]); }
function adv5_tls5($c) {
  // ok: php-tls-verification-disabled
  curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true); curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 2); }
function adv5_tls8() {
  // ruleid: php-tls-verification-disabled
  $r = Http::withoutVerifying()->get($u); }
function adv5_tls9() {
  // ruleid: php-tls-verification-disabled
  $r = $client->request('GET', $u, ['verify' => false]); }

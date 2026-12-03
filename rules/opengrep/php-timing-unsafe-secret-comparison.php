<?php
// Annotated test file for php-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.

function github_webhook($secret)
{
    $payload = file_get_contents('php://input');
    $signature = $_SERVER['HTTP_X_HUB_SIGNATURE_256'] ?? '';
    $expected = 'sha256=' . hash_hmac('sha256', $payload, $secret);
    // ruleid: php-timing-unsafe-secret-comparison
    if ($signature !== $expected) {
        http_response_code(401);
        exit;
    }
}

function inline_hmac($payload, $secret, $provided)
{
    // ruleid: php-timing-unsafe-secret-comparison
    return hash_hmac('sha256', $payload, $secret) == $provided;
}

function api_key_check($request, $config)
{
    // ruleid: php-timing-unsafe-secret-comparison
    if ($request->header('X-Api-Key') != $config['api_key']) {
        abort(401);
    }
}

function reset_password($user, $token)
{
    // ruleid: php-timing-unsafe-secret-comparison
    if (strcmp($user->reset_token, $token) === 0) {
        return true;
    }
}

function csrf($session)
{
    // ruleid: php-timing-unsafe-secret-comparison
    return $_POST['csrf_token'] === $session['csrf_token'];
}

// --- safe shapes ---

function safe($payload, $secret, $signature, $user, $password)
{
    $expected = 'sha256=' . hash_hmac('sha256', $payload, $secret);
    // ok: php-timing-unsafe-secret-comparison
    if (!hash_equals($expected, $signature)) {
        return false;
    }
    // ok: php-timing-unsafe-secret-comparison
    return password_verify($password, $user->password_hash);
}

function literal_keys($auth, $secret)
{
    // ok: php-timing-unsafe-secret-comparison
    if ('api_key' === $auth['method']) {
        return true;
    }
    // ok: php-timing-unsafe-secret-comparison
    return $secret !== 'default_secret';
}

function presence($token, $api_key, $signature, $token_type)
{
    // ok: php-timing-unsafe-secret-comparison
    if ($token === null) {
        return false;
    }
    // ok: php-timing-unsafe-secret-comparison
    if ($api_key == '') {
        return false;
    }
    // ok: php-timing-unsafe-secret-comparison
    if (strlen($signature) !== 64) {
        return false;
    }
    // ok: php-timing-unsafe-secret-comparison
    return $token_type === 'Bearer';
}

function checksum($file, $expected_digest)
{
    $digest = hash_file('sha256', $file);
    // ok: php-timing-unsafe-secret-comparison
    return $digest === $expected_digest;
}

function changed($old_token, $access_token)
{
    // ok: php-timing-unsafe-secret-comparison
    return $access_token !== $old_token;
}

// ---- Adversarial cases ----
function adv5_tm1($sig, $expected) {
  // ruleid: php-timing-unsafe-secret-comparison
  return $sig === hash_hmac('sha256', $body, $secret); }
function adv5_tm2($provided) {
  // ruleid: php-timing-unsafe-secret-comparison
  if ($provided !== $this->apiKey) { throw new \Exception(); } }
function adv5_tm3($provided) {
  // ok: php-timing-unsafe-secret-comparison
  if (!hash_equals($this->apiKey, $provided)) { throw new \Exception(); } }
function adv5_tm4($type) {
  // ok: php-timing-unsafe-secret-comparison
  if ($type === 'token') { return 1; } }
function adv5_enum_case_is_not_a_secret($signature) {
  // ok: php-timing-unsafe-secret-comparison
  if ($signature === HookSignature::OneToOne) { return 1; }
  // ok: php-timing-unsafe-secret-comparison
  elseif (HookSignature::PassArguments === $signature) { return 2; }
  return 0;
}

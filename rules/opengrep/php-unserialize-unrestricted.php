<?php
// Annotated test file for php-unserialize-unrestricted. Deliberately vulnerable: do not run.

function load(string $path)
{
    // ruleid: php-unserialize-unrestricted
    return unserialize(file_get_contents($path));
}

function fromCache($redis, $key)
{
    $raw = $redis->get($key);
    // ruleid: php-unserialize-unrestricted
    $value = unserialize($raw);
    // ruleid: php-unserialize-unrestricted
    $other = unserialize($raw, ['allowed_classes' => true]);
    return [$value, $other];
}

function restricted($raw)
{
    // ok: php-unserialize-unrestricted
    $a = unserialize($raw, ['allowed_classes' => false]);
    // ok: php-unserialize-unrestricted
    $b = unserialize($raw, ['allowed_classes' => [DateTimeImmutable::class]]);
    // ok: php-unserialize-unrestricted
    $c = unserialize('a:1:{i:0;s:3:"foo";}');
    // ok: php-unserialize-unrestricted
    $d = json_decode($raw, true);
    // ok: php-unserialize-unrestricted
    $e = $serializer->unserialize($raw);
    return [$a, $b, $c, $d, $e];
}

// ---- Adversarial cases ----
function adv5_un1($data) {
  // ruleid: php-unserialize-unrestricted
  return unserialize($data); }
function adv5_un2($data) {
  // ok: php-unserialize-unrestricted
  return unserialize($data, ['allowed_classes' => [Foo::class]]); }
function adv5_un3() {
  // ok: php-unserialize-unrestricted
  return unserialize('a:0:{}'); }
function adv5_un4($data) {
  // ruleid: php-unserialize-unrestricted
  return unserialize($data, ['allowed_classes' => true]); }

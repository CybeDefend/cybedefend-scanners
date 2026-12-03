<?php
// Annotated test file for php-phpinfo-exposure. Deliberately vulnerable: do not run.

if (isset($_GET['debug'])) {
    // ruleid: php-phpinfo-exposure
    phpinfo();
}

function diagnostics()
{
    // ruleid: php-phpinfo-exposure
    phpinfo(INFO_ENVIRONMENT);
    // ok: php-phpinfo-exposure
    phpinfo(INFO_GENERAL | INFO_MODULES);
    // ok: php-phpinfo-exposure
    $version = phpversion();
    // ok: php-phpinfo-exposure
    return $this->phpinfo();
}

// ---- Adversarial cases ----
function adv5_pi1() {
  // ruleid: php-phpinfo-exposure
  phpinfo(); }
function adv5_pi2() {
  // ok: php-phpinfo-exposure
  if (PHP_SAPI === 'cli') { echo 'x'; } }

<?php
// Annotated test file for php-tainted-xpath-injection. Deliberately vulnerable: do not run.

function findUser(DOMDocument $doc)
{
    $xpath = new DOMXPath($doc);
    $name = $_POST['user'];
    // ruleid: php-tainted-xpath-injection
    $nodes = $xpath->query("//user[name='$name' and password='" . $_POST['pass'] . "']");
    // ruleid: php-tainted-xpath-injection
    $count = $xpath->evaluate('count(//item[@cat="' . $_GET['cat'] . '"])');
    return [$nodes, $count];
}

function simple(SimpleXMLElement $xml)
{
    // ruleid: php-tainted-xpath-injection
    return $xml->xpath('//book[author="' . $_GET['author'] . '"]');
}

function safe(DOMDocument $doc, SimpleXMLElement $xml, PDO $pdo)
{
    $xpath = new DOMXPath($doc);
    // ok: php-tainted-xpath-injection
    $a = $xpath->query('//item[@id=' . (int) $_GET['id'] . ']');
    // ok: php-tainted-xpath-injection
    $b = $xml->xpath('//book');
    $cat = $_GET['cat'];
    if (!preg_match('/^[a-z]+$/', $cat)) {
        return null;
    }
    // ok: php-tainted-xpath-injection
    $c = $xpath->query("//item[@cat='$cat']");
    // ok: php-tainted-xpath-injection
    $d = $pdo->query('SELECT 1');
    return [$a, $b, $c, $d];
}

// ---- Adversarial cases ----
function adv5_xp1($xp) {
  // ruleid: php-tainted-xpath-injection
  $xp->query("//user[name='" . $_GET['n'] . "']"); }
function adv5_xp2($xml) {
  // ruleid: php-tainted-xpath-injection
  $xml->xpath("//user[@id='{$_GET['id']}']"); }

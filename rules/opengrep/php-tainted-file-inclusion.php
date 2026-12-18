<?php
// Annotated test file for php-tainted-file-inclusion. Deliberately vulnerable: do not run.

function page()
{
    $page = $_GET['page'];
    // ruleid: php-tainted-file-inclusion
    include $page;
    // ruleid: php-tainted-file-inclusion
    include_once 'pages/' . $page . '.php';
    // ruleid: php-tainted-file-inclusion
    require __DIR__ . "/lang/{$_COOKIE['lang']}.php";
    // ruleid: php-tainted-file-inclusion
    require_once($_POST['module']);
}

function laravelStyle(\Illuminate\Http\Request $request)
{
    // ruleid: php-tainted-file-inclusion
    return include resource_path('partials/' . $request->input('partial'));
}

function safePages()
{
    $pages = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];
    $page = $_GET['page'] ?? 'home';
    // ok: php-tainted-file-inclusion
    include $pages[$page] ?? 'pages/home.php';
    // ok: php-tainted-file-inclusion
    include 'pages/' . basename($_GET['p']) . '.php';
    $lang = $_GET['lang'];
    if (!in_array($lang, ['en', 'fr'], true)) {
        $lang = 'en';
    }
    // ok: php-tainted-file-inclusion
    require __DIR__ . "/lang/$lang.php";
}

function wordpressStyle()
{
    $plugin_page = wp_unslash($_GET['page']);
    if (validate_file($plugin_page)) {
        wp_die('Invalid plugin page.');
    }
    // ok: php-tainted-file-inclusion
    include WP_PLUGIN_DIR . "/$plugin_page";
}

function constant()
{
    // ok: php-tainted-file-inclusion
    require_once __DIR__ . '/vendor/autoload.php';
    // ok: php-tainted-file-inclusion
    include CONFIG_DIR . '/settings.php';
}

// ---- Adversarial cases ----
function adv5_inc1() {
  // ruleid: php-tainted-file-inclusion
  include $_GET['page'] . '.php'; }
function adv5_inc2() {
  // ok: php-tainted-file-inclusion
  $pages = ['home', 'about']; if (in_array($_GET['page'], $pages)) { include $_GET['page'] . '.php'; } }
function adv5_inc3() {
  // ruleid: php-tainted-file-inclusion
  require_once __DIR__ . '/modules/' . $_REQUEST['m'] . '/index.php'; }
function adv5_inc4() {
  // ok: php-tainted-file-inclusion
  include __DIR__ . '/tpl/' . basename($_GET['t']) . '.php'; }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedFileInclusionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }
}

class TaintedFileInclusionFlowController
{
    use TaintedFileInclusionFlowTrait;

    private TaintedFileInclusionFlowService $service;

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
        // ruleid: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedFileInclusionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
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

class TaintedFileInclusionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }

    public function runChecked($v)
    {
        // ok: php-tainted-file-inclusion
        include 'pages/' . $v . '.php';
    }
}

function tainted_file_inclusion_flow_function($v)
{
    // ruleid: php-tainted-file-inclusion
    include 'pages/' . $v . '.php';
}

tainted_file_inclusion_flow_function($_POST['value']);

// An included template resolved and confined to its directory.
function inc_confined_template()
{
    $dir = '/var/app/templates/';
    $path = realpath($dir . $_GET['tpl'] . '.php');
    if (!str_starts_with($path, $dir)) {
        exit;
    }
    // ok: php-tainted-file-inclusion
    include $path;
}

function inc_unconfined_template()
{
    $dir = '/var/app/templates/';
    $path = $dir . $_GET['tpl'] . '.php';
    // ruleid: php-tainted-file-inclusion
    include $path;
}

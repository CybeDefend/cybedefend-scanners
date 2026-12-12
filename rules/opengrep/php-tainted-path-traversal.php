<?php
// Annotated test file for php-tainted-path-traversal. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\BinaryFileResponse;

function download()
{
    $name = $_GET['file'];
    // ruleid: php-tainted-path-traversal
    readfile('/var/app/exports/' . $name);
    // ruleid: php-tainted-path-traversal
    $data = file_get_contents("/var/app/exports/$name");
    // ruleid: php-tainted-path-traversal
    unlink(UPLOAD_DIR . '/' . $_POST['delete']);
    // ruleid: php-tainted-path-traversal
    $fh = fopen($_REQUEST['log'], 'r');
    // ruleid: php-tainted-path-traversal
    file_put_contents('/tmp/' . $_GET['name'], $_POST['body']);
    // Existence checks are not reported: they only leak whether a file exists (and on PHP < 8 a phar:// path).
    // ok: php-tainted-path-traversal
    $exists = file_exists($_GET['avatar']);
    return [$data, $fh];
}

class FileController
{
    public function show(\Symfony\Component\HttpFoundation\Request $request)
    {
        $path = $this->dir . '/' . $request->query->get('path');
        // ruleid: php-tainted-path-traversal
        return new BinaryFileResponse($path);
    }

    public function laravel(Request $request)
    {
        // ruleid: php-tainted-path-traversal
        return response()->download(storage_path('app/reports/' . $request->input('report')));
    }

    public function upload(Request $request)
    {
        $file = $request->file('avatar');
        // ruleid: php-tainted-path-traversal
        $file->move(public_path('avatars'), $request->input('filename'));
        // ok: php-tainted-path-traversal
        $file->move(public_path('avatars'), $file->hashName());
        // ok: php-tainted-path-traversal
        $file->move(public_path('avatars'), $file->getClientOriginalName());
    }

    public function safe(Request $request)
    {
        $name = basename($request->input('report'));
        // ok: php-tainted-path-traversal
        $a = file_get_contents(storage_path('app/reports/' . $name));
        // ok: php-tainted-path-traversal
        $b = readfile('/var/app/exports/' . (int) $_GET['id'] . '.csv');
        // ok: php-tainted-path-traversal
        $body = file_get_contents('php://input');
        $base = realpath('/var/app/exports');
        $full = realpath($base . '/' . $_GET['file']);
        if ($full === false || !str_starts_with($full, $base . '/')) {
            throw new RuntimeException('invalid path');
        }
        // ok: php-tainted-path-traversal
        $c = file_get_contents($full);
        // ok: php-tainted-path-traversal
        move_uploaded_file($_FILES['doc']['tmp_name'], '/var/uploads/' . $_FILES['doc']['name']);
        // ok: php-tainted-path-traversal
        $d = readfile(UPLOAD_DIR . '/' . str_replace('..', '', $_GET['file']));
        $edit = wp_unslash($_REQUEST['file']);
        validate_file_to_edit($edit, $allowed_files);
        // ok: php-tainted-path-traversal
        $e = fopen($edit, 'r');
        return [$a, $b, $body, $c, $d, $e];
    }

    public function notAPath(Request $request, $repo)
    {
        // ok: php-tainted-path-traversal
        $repo->move($request->input('page'), $request->input('target'));
        // ok: php-tainted-path-traversal
        return file_get_contents(config('app.template'));
    }
}

// ---- Adversarial cases ----
function adv5_p1() {
  // ruleid: php-tainted-path-traversal
  readfile('/var/www/files/' . $_GET['f']); }
function adv5_p2() {
  // ok: php-tainted-path-traversal
  readfile('/var/www/files/' . basename($_GET['f'])); }
function adv5_p3() {
  // ok: php-tainted-path-traversal
  $p = realpath('/var/www/files/' . $_GET['f']); if ($p === false || strpos($p, '/var/www/files/') !== 0) { die(); } readfile($p); }
function adv5_p4() {
  // ruleid: php-tainted-path-traversal
  unlink(UPLOAD_DIR . $_POST['name']); }
function adv5_p5() {
  // ruleid: php-tainted-path-traversal
  file_put_contents('/data/' . $_POST['name'], $_POST['body']); }
function adv5_p7() {
  // ok: php-tainted-path-traversal
  move_uploaded_file($_FILES['f']['tmp_name'], '/uploads/' . bin2hex(random_bytes(8)) . '.png'); }
function adv5_p8() {
  // ruleid: php-tainted-path-traversal
  $h = fopen($_GET['file'], 'r'); }
function adv5_p9() {
  // ok: php-tainted-path-traversal
  $p = realpath(BASE . '/' . $_GET['f']); if (!str_starts_with($p, BASE . '/')) { exit; } echo file_get_contents($p); }
function adv5_p11() {
  // ruleid: php-tainted-path-traversal
  echo file_get_contents(str_replace('../', '', $_GET['f'])); }
function adv5_s4() {
  // ok: php-tainted-path-traversal
  echo file_get_contents('https://api.example.com/v1/items/' . $_GET['id']); }
function adv5_s6() {
  // ok: php-tainted-path-traversal
  $host = parse_url($_GET['url'], PHP_URL_HOST); if (!in_array($host, ['a.example.com'], true)) { die(); } echo file_get_contents($_GET['url']); }
function adv5_ssrf1() {
  $url = $_POST['url'];
  UrlSafetyChecker::assertSafe($url);
  // ok: php-tainted-path-traversal
  file_get_contents($url); }
class Adv5SymfonyFilesystemController
{
    public function fetch(Request $request)
    {
        $url = $request->get('url', '');
        // ruleid: php-tainted-path-traversal
        $this->filesystem->copy($url, $this->tmpFile);
    }

    public function drop(Request $request, Filesystem $fs)
    {
        // ruleid: php-tainted-path-traversal
        $fs->remove($this->cacheDir . '/' . $request->query->get('name'));
        // ok: php-tainted-path-traversal
        $fs->remove($this->cacheDir . '/' . basename($request->query->get('name')));
        // ok: php-tainted-path-traversal
        $fs->remove($this->cacheDir . '/thumbs');
    }

    public function other(Request $request)
    {
        // An unrelated object with a copy() method.
        // ok: php-tainted-path-traversal
        $this->clipboard->copy($request->get('text'));
    }
}
function adv5_reset_when_pattern_fails() {
  $id = $_GET['id'] ?? '0';
  if (!is_string($id) || preg_match('/\\A[A-Za-z0-9_-]{1,11}\\z/', $id) !== 1) {
    $id = '0';
  }
  $ico = FAVICONS_DIR . $id . '.ico';
  // ok: php-tainted-path-traversal
  readfile($ico);
}
function adv5_pattern_result_ignored() {
  $id = $_GET['id'] ?? '0';
  if (!is_string($id) || strlen($id) > 11) {
    $id = substr($id, 0, 11);
  }
  // ruleid: php-tainted-path-traversal
  readfile(FAVICONS_DIR . $id . '.ico');
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedPathTraversalFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }
}

class TaintedPathTraversalFlowController
{
    use TaintedPathTraversalFlowTrait;

    private TaintedPathTraversalFlowService $service;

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
        // ruleid: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedPathTraversalFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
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

class TaintedPathTraversalFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-path-traversal
        readfile('/var/app/exports/' . $v);
    }
}

function tainted_path_traversal_flow_function($v)
{
    // ruleid: php-tainted-path-traversal
    readfile('/var/app/exports/' . $v);
}

tainted_path_traversal_flow_function($_POST['value']);

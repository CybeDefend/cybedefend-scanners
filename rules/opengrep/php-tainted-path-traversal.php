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

// WordPress REST API callback with the request named freely.
function path_wp_rest_download(\WP_REST_Request $req_data)
{
    // ruleid: php-tainted-path-traversal
    readfile(WP_CONTENT_DIR . '/exports/' . $req_data['file']);
    // ok: php-tainted-path-traversal
    readfile(WP_CONTENT_DIR . '/exports/' . basename($req_data['file']));
}

// Symfony routed action: the path segment selects the file.
class PathRouteArgumentController
{
    #[Route('/files/{path}', name: 'file', requirements: ['path' => '.+'])]
    public function show(string $path): Response
    {
        // ruleid: php-tainted-path-traversal
        return new Response(file_get_contents('/srv/files/' . $path));
    }

    #[Route('/files/{name}/meta', name: 'file_meta')]
    public function meta(string $name): Response
    {
        // ok: php-tainted-path-traversal
        return new Response(file_get_contents('/srv/files/' . basename($name) . '.json'));
    }
}

// An object built from a request value is tainted as a whole: the analysis does
// not tell the field the constructor fills from the request (source) from the
// one it fills itself (tmpfile). Engine limit: fields are not tracked through
// a constructor.
class PathResendMessage
{
    private $source;
    private $tmpfile;

    public function __construct($args)
    {
        $this->source = $args['source'];
        $this->tmpfile = tempnam(sys_get_temp_dir(), 'msg');
    }

    public function pathResendSave($target)
    {
        // todook: php-tainted-path-traversal
        rename($this->tmpfile, $target);
    }

    public function pathResendRead()
    {
        // ruleid: php-tainted-path-traversal
        return file_get_contents($this->source);
    }
}

function path_resend_action()
{
    $message = new PathResendMessage(['source' => $_GET['source']]);
    $message->pathResendSave('/var/spool/out.eml');
    return $message->pathResendRead();
}

// A session save handler: the id is the value of the session cookie.
final class PathFileSessionHandler extends PathBaseHandler implements \SessionHandlerInterface
{
    private $directory;

    public function read(string $id): string
    {
        // ruleid: php-tainted-path-traversal
        return file_get_contents($this->pathSessionFilename($id));
    }

    public function write($id, $data): bool
    {
        // ruleid: php-tainted-path-traversal
        return file_put_contents($this->directory . '/' . $id, $data) !== false;
    }

    public function destroy($id): bool
    {
        // ok: php-tainted-path-traversal
        return unlink($this->directory . '/' . basename($id));
    }

    public function open($path, $name): bool
    {
        // ok: php-tainted-path-traversal
        return is_dir($path) || mkdir($path);
    }

    private function pathSessionFilename($id)
    {
        return sprintf('%s/%s', $this->directory, $id);
    }
}

// The same method names in a class that is not a session handler.
class PathReportStore
{
    public function read($id)
    {
        // ok: php-tainted-path-traversal
        return file_get_contents('/srv/reports/' . $id);
    }
}

// Laravel's Filesystem, injected as $files, works on raw paths.
class PathThemeController
{
    private $files;

    public function show(Request $request)
    {
        // ruleid: php-tainted-path-traversal
        return $this->files->get(resource_path('themes/' . $request->input('theme') . '.json'));
    }

    public function remove(Request $request, Filesystem $files)
    {
        // ruleid: php-tainted-path-traversal
        $files->delete(storage_path('exports/' . $request->input('name')));
        // ok: php-tainted-path-traversal
        $files->delete(storage_path('exports/' . basename($request->input('name'))));
        // ok: php-tainted-path-traversal
        $upload = $request->files->get($request->input('field'));
    }
}

// A pattern with a wildcard checks the extension, not the directory.
function path_import_checked_by_suffix()
{
    if (!preg_match("/.*\\.mp4$/i", $_POST['fileURI'])) {
        return false;
    }
    $info = pathinfo($_POST['fileURI']);
    // ruleid: php-tainted-path-traversal
    return file_get_contents($info['dirname'] . '/' . $info['filename'] . '.txt');
}

function path_import_checked_by_name()
{
    $name = $_POST['name'];
    if (!preg_match('/^[\w-]+\.mp4$/', $name)) {
        return false;
    }
    // ok: php-tainted-path-traversal
    return file_get_contents('/srv/import/' . $name);
}

function path_import_unanchored_prefix()
{
    $name = $_POST['name'];
    if (!preg_match('/^[a-z]+/', $name)) {
        return false;
    }
    // ruleid: php-tainted-path-traversal
    return file_get_contents('/srv/import/' . $name);
}

// pathinfo() keeps the directory of the request value in 'dirname'; its
// name parts hold no directory.
function path_pathinfo_parts()
{
    $info = pathinfo($_GET['file']);
    // ruleid: php-tainted-path-traversal
    readfile($info['dirname'] . '/notes.txt');
    // ok: php-tainted-path-traversal
    readfile('/srv/docs/' . $info['basename']);
    // ok: php-tainted-path-traversal
    readfile('/srv/docs/' . $info['filename'] . '.' . $info['extension']);
}

// The uploaded file is read as a property of a form request.
class PathUploadSongController extends Controller
{
    public function __invoke(PathUploadSongRequest $request)
    {
        // ok: php-tainted-path-traversal
        $request->file->move(storage_path('tmp'), $request->file->getClientOriginalName());
        // ruleid: php-tainted-path-traversal
        $request->file->move(storage_path('tmp'), $request->target_name);
    }
}

// A resolved path compared with its base directory through the Laravel /
// October starts_with() helper, or with strncmp().
class PathAssetStore
{
    protected function pathResolveChecked($directory, $fileName)
    {
        $path = realpath($directory . $fileName);
        if (!starts_with($path, $directory)) {
            return false;
        }
        return $path;
    }

    protected function pathResolveUnchecked($directory, $fileName)
    {
        return $directory . $fileName;
    }

    public function pathDeleteChecked()
    {
        $fullPath = $this->pathResolveChecked('/var/app/themes/demo/assets/', $_POST['fileName']);
        // ok: php-tainted-path-traversal
        unlink($fullPath);
    }

    public function pathDeleteUnchecked()
    {
        $fullPath = $this->pathResolveUnchecked('/var/app/themes/demo/assets/', $_POST['fileName']);
        // ruleid: php-tainted-path-traversal
        unlink($fullPath);
    }

    public function pathReadPrefixCompared()
    {
        $base = '/var/app/exports/';
        $path = realpath($base . $_GET['name']);
        if ($path === false || strncmp($path, $base, strlen($base)) !== 0) {
            exit;
        }
        // ok: php-tainted-path-traversal
        readfile($path);
    }
}

// A superglobal entry overwritten with a checked value holds that value.
function path_superglobal_rewritten()
{
    $base = realpath('/var/app/videos');
    $dir = realpath(dirname($_POST['fileURI']));
    if ($dir === false || strpos($dir . '/', $base . '/') !== 0) {
        exit;
    }
    $_POST['fileURI'] = $dir . '/' . basename($_POST['fileURI']);
    // ok: php-tainted-path-traversal
    copy($_POST['fileURI'], '/tmp/import.mp4');
    // ruleid: php-tainted-path-traversal
    unlink($_POST['previous']);
    $_POST['name'] = trim($_POST['name']);
    // ruleid: php-tainted-path-traversal
    unlink('/var/app/uploads/' . $_POST['name']);
}

// A group captured with a wildcard is a piece of the subject.
function path_preg_match_capture()
{
    if (preg_match('#/files/(.+)$#', $_SERVER['REQUEST_URI'], $m)) {
        // The matches array is not followed (a propagator for it cost a third
        // of the rule's time on Laravel applications).
        // todoruleid: php-tainted-path-traversal
        readfile('/var/app/files/' . $m[1]);
    }
    if (preg_match('/^([a-z0-9]+)$/', $_GET['name'], $n)) {
        // ok: php-tainted-path-traversal
        readfile('/var/app/files/' . $n[1]);
    }
}

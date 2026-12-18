<?php
// Annotated test file for php-tainted-command-injection. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Process;
use Symfony\Component\Process\Process as SymfonyProcess;

function ping()
{
    $host = $_GET['host'];
    // ruleid: php-tainted-command-injection
    $out = shell_exec('ping -c 3 ' . $host);
    // ruleid: php-tainted-command-injection
    system("nslookup $host");
    // ruleid: php-tainted-command-injection
    exec(sprintf('traceroute %s', $host), $lines);
    // ruleid: php-tainted-command-injection
    $res = `whois $host`;
    // ruleid: php-tainted-command-injection
    passthru('dig ' . $_POST['domain']);
    return $out . $res;
}

function convert(Request $request)
{
    $file = $request->input('file');
    $cmd = "convert $file out.png";
    // ruleid: php-tainted-command-injection
    $p = popen($cmd, 'r');
    // ruleid: php-tainted-command-injection
    proc_open('ffmpeg -i ' . $file, [], $pipes);
    // ruleid: php-tainted-command-injection
    Process::run('git log ' . $request->query('ref'));
    return $p;
}

class ExportController
{
    public function export(\Symfony\Component\HttpFoundation\Request $request)
    {
        $name = $request->query->get('name');
        // ruleid: php-tainted-command-injection
        SymfonyProcess::fromShellCommandline('tar czf /tmp/' . $name . '.tgz data')->run();
        // ok: php-tainted-command-injection
        SymfonyProcess::fromShellCommandline('tar czf "/tmp/${:NAME}.tgz" data')->run(null, ['NAME' => $name]);
        // ok: php-tainted-command-injection
        (new SymfonyProcess(['tar', 'czf', '/tmp/' . $name . '.tgz', 'data']))->run();
        // ruleid: php-tainted-command-injection
        $ua = shell_exec('logger ' . $request->headers->get('User-Agent'));
        return $ua;
    }
}

function safeVariants(Request $request)
{
    $host = $_GET['host'];
    // ok: php-tainted-command-injection
    $a = shell_exec('ping -c 3 ' . escapeshellarg($host));
    $quoted = escapeshellarg($request->input('file'));
    // ok: php-tainted-command-injection
    system("convert $quoted out.png");
    // ok: php-tainted-command-injection
    proc_open(['ping', '-c', '3', '--', $host], [], $pipes);
    // ok: php-tainted-command-injection
    Process::run(['git', 'log', $request->query('ref')]);
    $count = (int) $_GET['count'];
    // ok: php-tainted-command-injection
    exec('seq ' . $count);
    // ok: php-tainted-command-injection
    exec('seq ' . intval($_GET['n']));
    $mode = $_GET['mode'];
    if (!in_array($mode, ['fast', 'slow'], true)) {
        throw new InvalidArgumentException('bad mode');
    }
    // ok: php-tainted-command-injection
    exec('run --' . $mode);
    return $a;
}

function fromConfig(array $config)
{
    // ok: php-tainted-command-injection
    exec($config['backup_command']);
    // ok: php-tainted-command-injection
    system('uptime');
}

function sessionValue(Request $request)
{
    // ok: php-tainted-command-injection
    exec('notify ' . $request->session()->get('ticket'));
    // ok: php-tainted-command-injection
    exec('notify ' . $request->user()->id);
}

function helper($arg)
{
    // ruleid: php-tainted-command-injection
    exec('echo ' . $arg);
}

function caller()
{
    // Cross-function flows are not followed (intraprocedural analysis).
    helper($_GET['x']);
}

// Slim / PSR-7, Laminas, CodeIgniter 3 and Yii 2 sources.
function slim_ping($request, $response)
{
    $body = $request->getParsedBody();
    // ruleid: php-tainted-command-injection
    exec('ping -c 1 ' . $body['host']);
    // ok: php-tainted-command-injection
    exec('ping -c 1 ' . escapeshellarg($body['host']));
    // ruleid: php-tainted-command-injection
    shell_exec('nslookup ' . $request->getHeaderLine('X-Lookup'));
}

class ToolsController
{
    public function convertAction()
    {
        // ruleid: php-tainted-command-injection
        system('convert ' . $this->params()->fromPost('file') . ' out.png');
    }

    public function archive()
    {
        // ruleid: php-tainted-command-injection
        passthru('tar czf /tmp/a.tgz ' . $this->input->post('dir'));
        // ruleid: php-tainted-command-injection
        shell_exec('du -sh ' . Yii::$app->request->post('path'));
        // ok: php-tainted-command-injection
        shell_exec('du -sh ' . escapeshellarg(Yii::$app->request->post('path')));
    }
}

// ---- Adversarial cases ----
function adv5_cmd1() {
  // ruleid: php-tainted-command-injection
  system("convert " . $_GET['f'] . " out.png"); }
function adv5_cmd2() {
  // ok: php-tainted-command-injection
  system("convert " . escapeshellarg($_GET['f']) . " out.png"); }
function adv5_cmd3() {
  // ruleid: php-tainted-command-injection
  $o = `ls {$_GET['d']}`; }
function adv5_cmd4() {
  // ruleid: php-tainted-command-injection
  passthru('ping -c 1 ' . $_POST['h']); }
function adv5_cmd5() {
  // ruleid: php-tainted-command-injection
  $p = popen("grep " . $_GET['q'] . " /var/log/x", "r"); }
function adv5_cmd6() {
  // ruleid: php-tainted-command-injection
  $p = proc_open("tar xf " . $_FILES['a']['name'], [], $pipes); }
function adv5_cmd7() {
  // ok: php-tainted-command-injection
  $p = proc_open(['tar', 'xf', $_GET['f']], [], $pipes); }
function adv5_cmd8() {
  // ok: php-tainted-command-injection
  exec('ls ' . escapeshellcmd($_GET['d'])); }
function adv5_cmd9() {
  // ruleid: php-tainted-command-injection
  $f = "sh"; $f("-c " . $_GET['c']); shell_exec($_GET['c']); }
function adv5_cj1() {
  $a = $_GET['a']; $b = $_GET['b'];
  // ok: php-tainted-command-injection
  if (is_numeric($a) && is_numeric($b)) { shell_exec('ping ' . $b); } }
function adv5_cj2() {
  $a = $_GET['a']; $b = $_GET['b'];
  if (!is_numeric($a) || !is_numeric($b)) { exit; }
  // The guard leaves before the use: a statement-sequence check, not covered (too slow on large files).
  // todook: php-tainted-command-injection
  shell_exec('ping ' . $b); }
function adv5_cj3() {
  $a = $_GET['a']; $b = $_GET['b'];
  if (!is_numeric($a) || !in_array($b, ['x', 'y'], true)) { return; }
  // The guard leaves before the use: a statement-sequence check, not covered (too slow on large files).
  // todook: php-tainted-command-injection
  shell_exec('ping ' . $b); }
function adv5_cj4() {
  $a = $_GET['a']; $b = $_GET['b'];
  // ruleid: php-tainted-command-injection
  if (isset($a) && ctype_digit($a)) { shell_exec('ping ' . $b); } }
function adv5_cj5() {
  $b = $_GET['b'];
  // ok: php-tainted-command-injection
  if ($b != '' && preg_match('/^[a-z]+$/', $b)) { shell_exec('ping ' . $b); } }
function adv5_cj6() {
  $b = $_GET['b'];
  if ($b == '' || !preg_match('/^[a-z]+$/', $b)) { die(); }
  // ok: php-tainted-command-injection
  shell_exec('ping ' . $b); }
function adv5_cj7() {
  $b = $_GET['b'];
  // ruleid: php-tainted-command-injection
  if (strlen($b) > 3 || is_numeric($b)) { shell_exec('ping ' . $b); } }
function adv5_cj8() {
  $octet = explode(".", $_REQUEST['ip']);
  if (is_numeric($octet[0]) && is_numeric($octet[1]) && sizeof($octet) == 2) {
    $target = $octet[0] . '.' . $octet[1];
    // ok: php-tainted-command-injection
    shell_exec('ping ' . $target); } }
function adv5_cj9() {
  $octet = explode(".", $_REQUEST['ip']);
  // ruleid: php-tainted-command-injection
  if (is_numeric($octet[0]) && is_numeric($octet[1])) { shell_exec('ping ' . $octet[2]); } }
function adv5_cj10() {
  if (!is_numeric($_GET['n'])) { exit; }
  // The guard leaves before the use: a statement-sequence check, not covered (too slow on large files).
  // todook: php-tainted-command-injection
  shell_exec('sleep ' . $_GET['n']); }
function adv5_cj11() {
  // ok: php-tainted-command-injection
  if (preg_match('/^[a-z0-9]+$/', $_GET['host'])) { shell_exec('ping ' . $_GET['host']); } }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedCommandInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-command-injection
        system("nslookup $v");
    }
}

class TaintedCommandInjectionFlowController
{
    use TaintedCommandInjectionFlowTrait;

    private TaintedCommandInjectionFlowService $service;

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
        // ruleid: php-tainted-command-injection
        system("nslookup $v");
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-command-injection
        system("nslookup $v");
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-command-injection
        system("nslookup $v");
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-command-injection
        system("nslookup $v");
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedCommandInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-command-injection
        system("nslookup $v");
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

class TaintedCommandInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-command-injection
        system("nslookup $v");
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-command-injection
        system("nslookup $v");
    }

    public function runChecked($v)
    {
        // ok: php-tainted-command-injection
        system("nslookup $v");
    }
}

function tainted_command_injection_flow_function($v)
{
    // ruleid: php-tainted-command-injection
    system("nslookup $v");
}

tainted_command_injection_flow_function($_POST['value']);

// October CMS, Winter CMS and ThinkPHP read the request through helper functions.
function cmd_october_helpers()
{
    // ruleid: php-tainted-command-injection
    system('convert ' . get('file') . ' out.png');
    // ruleid: php-tainted-command-injection
    system('convert ' . post('file') . ' out.png');
    // ruleid: php-tainted-command-injection
    system('convert ' . input('file') . ' out.png');
    // ok: php-tainted-command-injection
    system('convert ' . escapeshellarg(input('file')) . ' out.png');
    // ok: php-tainted-command-injection
    system('convert ' . get_option('thumbnail_source') . ' out.png');
}

// WordPress REST API callback: the request is read as an array or through get_param().
function cmd_wp_rest_callback(WP_REST_Request $data)
{
    // ruleid: php-tainted-command-injection
    exec('wkhtmltopdf ' . $data['url'] . ' /tmp/out.pdf');
    // ruleid: php-tainted-command-injection
    exec('wkhtmltopdf ' . $data->get_param('url') . ' /tmp/out.pdf');
    // ok: php-tainted-command-injection
    exec('wkhtmltopdf ' . escapeshellarg($data['url']) . ' /tmp/out.pdf');
    // ok: php-tainted-command-injection
    exec('wkhtmltopdf --page-size ' . absint($data['size']) . ' in.html /tmp/out.pdf');
}

function cmd_plain_array_argument(array $data)
{
    // ok: php-tainted-command-injection
    exec('wkhtmltopdf ' . $data['url'] . ' /tmp/out.pdf');
}

// Symfony: a string argument of a routed action is a segment of the path.
class CmdRouteArgumentController
{
    #[Route('/thumbs/{name}', name: 'thumb')]
    public function thumb(string $name): Response
    {
        // ruleid: php-tainted-command-injection
        system('convert /srv/img/' . $name . ' /srv/thumbs/out.png');
        return new Response('ok');
    }

    #[Route('/pages/{page}/{name}', name: 'page')]
    public function page(int $page, string $name): Response
    {
        // ok: php-tainted-command-injection
        system('pdftk in.pdf cat ' . $page . ' output out.pdf');
        // ok: php-tainted-command-injection
        system('convert /srv/img/' . escapeshellarg($name) . ' /srv/thumbs/out.png');
        return new Response('ok');
    }

    /**
     * @Route("/old/{slug}")
     */
    public function old(string $slug)
    {
        // ruleid: php-tainted-command-injection
        system('convert /srv/img/' . $slug . ' /srv/thumbs/out.png');
    }

    public function notRouted(string $name)
    {
        // ok: php-tainted-command-injection
        system('convert /srv/img/' . $name . ' /srv/thumbs/out.png');
    }
}

// CakePHP 2: the request data is a property of the request object.
class CmdThemesController extends AppController
{
    public function admin_add()
    {
        $name = $this->request->data['Theme']['file']['name'];
        // ruleid: php-tainted-command-injection
        exec('unzip ' . TMP . $name);
        // ok: php-tainted-command-injection
        exec('unzip ' . escapeshellarg(TMP . $name));
        // ruleid: php-tainted-command-injection
        exec('convert ' . $this->params['url']['image']);
    }
}

// The same property name in a class that is not a controller.
class CmdThemeArchive
{
    private $params = ['image' => 'logo.png'];

    public function cmdArchiveConvert()
    {
        // ok: php-tainted-command-injection
        exec('convert ' . $this->params['image']);
    }
}

// Request accessors of Zend Framework 1, CodeIgniter, ThinkPHP and Yii.
class CmdLegacyFrameworkController extends Zend_Controller_Action
{
    public function convertAction()
    {
        // ruleid: php-tainted-command-injection
        system('convert ' . $this->_getParam('file'));
        // ruleid: php-tainted-command-injection
        system('convert ' . $this->_request->getParam('file'));
        // ruleid: php-tainted-command-injection
        system('convert ' . $this->uri->segment(3));
        // ruleid: php-tainted-command-injection
        system('convert ' . I('get.file'));
        // ruleid: php-tainted-command-injection
        system('convert ' . request()->param('file'));
        // ruleid: php-tainted-command-injection
        system('convert ' . \Yii::$app->request->getQueryParam('file'));
        // ok: php-tainted-command-injection
        system('convert ' . escapeshellarg($this->_getParam('file')));
        // ok: php-tainted-command-injection
        system('convert ' . I('config.default_image'));
    }
}

// Slim: route arguments of a route callable.
$app->get('/thumbs/{name}', function ($request, $response, $args) {
    // ruleid: php-tainted-command-injection
    system('convert /srv/img/' . $args['name']);
    // ok: php-tainted-command-injection
    system('convert /srv/img/' . escapeshellarg($args['name']));
    return $response;
});

function cmd_plain_args_array($options, $args)
{
    // ok: php-tainted-command-injection
    system('convert /srv/img/' . $args['name']);
}

// A path quoted segment by segment, in place, before it reaches the shell.
class CmdArchiveExtractor
{
    protected function cmdQuoteSegments($path)
    {
        $segments = explode('/', $path);
        foreach ($segments as $key => $value) {
            $segments[$key] = escapeshellarg($value);
        }
        return implode('/', $segments);
    }

    protected function cmdTrimSegments($path)
    {
        $segments = explode('/', $path);
        foreach ($segments as $key => $value) {
            $segments[$key] = trim($value);
        }
        return implode('/', $segments);
    }

    public function cmdExtractQuoted()
    {
        $source = $_POST['source'];
        // ok: php-tainted-command-injection
        exec('unzip -o ' . $this->cmdQuoteSegments($source));
    }

    public function cmdExtractTrimmed()
    {
        $source = $_POST['source'];
        // ruleid: php-tainted-command-injection
        exec('unzip -o ' . $this->cmdTrimSegments($source));
    }
}

// A command run on a remote host over SSH.
function cmd_remote_run($connection)
{
    // ruleid: php-tainted-command-injection
    ssh2_exec($connection, 'ls ' . $_GET['dir']);
    // ok: php-tainted-command-injection
    ssh2_exec($connection, 'ls ' . escapeshellarg($_GET['dir']));
}

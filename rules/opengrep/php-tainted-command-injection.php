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
    // todoruleid: php-tainted-command-injection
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

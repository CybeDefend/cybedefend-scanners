<?php
// Annotated test file for php-tainted-code-injection. Deliberately vulnerable: do not run.

use Symfony\Component\ExpressionLanguage\ExpressionLanguage;
use Symfony\Component\HttpFoundation\Request;

function dispatch()
{
    $action = $_GET['action'];
    // ruleid: php-tainted-code-injection
    call_user_func($action, $_GET['arg']);
    // ruleid: php-tainted-code-injection
    $action($_GET['arg']);
    // ruleid: php-tainted-code-injection
    return array_map($_POST['callback'], [1, 2, 3]);
}

function factory(Request $request)
{
    $class = $request->query->get('type');
    // ruleid: php-tainted-code-injection
    $handler = new $class();
    // ruleid: php-tainted-code-injection
    usort($items, $request->request->get('sorter'));
    // ruleid: php-tainted-code-injection
    call_user_func_array([$handler, 'run'], []) && call_user_func_array($request->get('fn'), []);
    return $handler;
}

function rules(Request $request)
{
    $language = new ExpressionLanguage();
    // ruleid: php-tainted-code-injection
    return $language->evaluate($request->query->get('rule'), ['user' => null]);
}

function allowlisted()
{
    $ops = [
        'add' => fn ($a, $b) => $a + $b,
        'mul' => fn ($a, $b) => $a * $b,
    ];
    $op = $_POST['op'];
    if (!isset($ops[$op])) {
        return null;
    }
    // ok: php-tainted-code-injection
    return $ops[$op]((float) $_POST['a'], (float) $_POST['b']);
}

function allowlistedName()
{
    $fn = $_GET['fn'];
    if (!in_array($fn, ['strtoupper', 'strtolower'], true)) {
        return null;
    }
    // ok: php-tainted-code-injection
    return call_user_func($fn, 'text');
}

function prefixed()
{
    // ok: php-tainted-code-injection
    $handler = 'handle_' . $_GET['step'];
    // ok: php-tainted-code-injection
    call_user_func('handle_' . $_GET['step']);
    // ok: php-tainted-code-injection
    return call_user_func($handler);
}

function suffixed()
{
    // ok: php-tainted-code-injection
    $controller = 'App\\Controller\\' . ucfirst($_GET['c']) . 'Controller';
    // ok: php-tainted-code-injection
    return new $controller();
}

function suffixOnly()
{
    $class = $_GET['type'] . 'Report';
    // ruleid: php-tainted-code-injection
    return new $class((int) $_GET['id']);
}

function constantCallables(array $items, $config)
{
    // ok: php-tainted-code-injection
    usort($items, 'strcmp');
    // ok: php-tainted-code-injection
    $mapped = array_map('trim', $_POST['names']);
    // ok: php-tainted-code-injection
    $cb = $config['formatter'];
    // ok: php-tainted-code-injection
    return $cb($mapped);
}

function expressionFromConfig(ExpressionLanguage $language, array $rule)
{
    // ok: php-tainted-code-injection
    return $language->evaluate($rule['condition'], ['value' => $_GET['v']]);
}

// ---- Adversarial cases ----
function adv5_c2() {
  // ruleid: php-tainted-code-injection
  $f = $_GET['fn']; $f($_GET['arg']); }
function adv5_c3() {
  // ruleid: php-tainted-code-injection
  call_user_func($_GET['cb'], 1); }
function adv5_c7() {
  // ruleid: php-tainted-code-injection
  array_map($_GET['cb'], [1]); }
function adv5_c8() {
  // ruleid: php-tainted-code-injection
  $o = new $_GET['class'](); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedCodeInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-code-injection
        call_user_func($v, 'arg');
    }
}

class TaintedCodeInjectionFlowController
{
    use TaintedCodeInjectionFlowTrait;

    private TaintedCodeInjectionFlowService $service;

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
        // ruleid: php-tainted-code-injection
        call_user_func($v, 'arg');
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-code-injection
        call_user_func($v, 'arg');
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-code-injection
        call_user_func($v, 'arg');
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-code-injection
        call_user_func($v, 'arg');
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedCodeInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-code-injection
        call_user_func($v, 'arg');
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

class TaintedCodeInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-code-injection
        call_user_func($v, 'arg');
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-code-injection
        call_user_func($v, 'arg');
    }

    public function runChecked($v)
    {
        // ok: php-tainted-code-injection
        call_user_func($v, 'arg');
    }
}

function tainted_code_injection_flow_function($v)
{
    // ruleid: php-tainted-code-injection
    call_user_func($v, 'arg');
}

tainted_code_injection_flow_function($_POST['value']);

// A closure written in place is applied to request data: the data does not
// choose the code.
class CodeInjectionClosureFlowController
{
    public function search(Request $request)
    {
        $tags = CodeInjectionClosureFlowSet::fromValues($request->input('tags'), CodeInjectionTagOption::class);
        $ops = CodeInjectionClosureFlowSet::fromSequence($request->input('sequence'));
        return CodeInjectionClosureFlowSet::apply($request->input('callback'), $request->input('tags'));
    }
}

class CodeInjectionClosureFlowSet
{
    public static function fromValues(array $values, string $class): array
    {
        // ok: php-tainted-code-injection
        return array_map(fn($val) => new $class($val), $values);
    }

    public static function fromSequence(string $sequence): array
    {
        $parts = explode(',', $sequence);
        // ok: php-tainted-code-injection
        return array_filter(array_map(function ($val) { return trim($val); }, $parts));
    }

    public static function apply($callback, array $values): array
    {
        // ruleid: php-tainted-code-injection
        return array_map($callback, $values);
    }
}

// Laravel: a path segment handed to the controller action names the class
// the container builds.
class CodeEmbedsController extends Controller
{
    public function show(string $embedKey, int $page)
    {
        // ruleid: php-tainted-code-injection
        $embed = app(str_replace('.', '\\', $embedKey));
        // ok: php-tainted-code-injection
        $pager = app(Paginator::class, ['page' => $page]);
        return $embed->render();
    }

    public function update(string $embedKey)
    {
        $class = str_replace('.', '\\', $embedKey);
        if (! in_array($class, [VideoEmbed::class, MapEmbed::class], true)) {
            abort(404);
        }
        // ok: php-tainted-code-injection
        return app($class)->save();
    }

    public function store(StoreEmbedRequest $request)
    {
        // ruleid: php-tainted-code-injection
        return resolve($request->type)->save();
    }

    public function preview(string $embedKey)
    {
        $class = str_replace('.', '\\', $embedKey);
        if (! is_a($class, EmbedContract::class, true)) {
            throw new \Exception("$class is not an embed");
        }
        // ok: php-tainted-code-injection
        return app($class)->render();
    }
}

class CodeEmbedFactory
{
    public function build(string $embedKey)
    {
        // ok: php-tainted-code-injection
        return app($embedKey);
    }
}

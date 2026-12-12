<?php
// Annotated test file for php-laravel-open-redirect. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Route;

class AuthController
{
    public function afterLogin(Request $request)
    {
        // ruleid: php-laravel-open-redirect
        return redirect($request->input('next'));
    }

    public function away(Request $request)
    {
        $url = $request->query('url');
        // ruleid: php-laravel-open-redirect
        return redirect()->away($url);
    }

    public function to()
    {
        // ruleid: php-laravel-open-redirect
        return Redirect::to(request('return_to'));
    }

    public function intended(Request $request)
    {
        // ruleid: php-laravel-open-redirect
        return redirect()->intended($request->header('referer'));
    }

    public function safe(Request $request)
    {
        // ok: php-laravel-open-redirect
        $a = redirect()->route('posts.show', ['post' => $request->input('id')]);
        // ok: php-laravel-open-redirect
        $b = redirect()->intended('/dashboard');
        // ok: php-laravel-open-redirect
        $c = redirect(route('search', ['q' => $request->input('q')]));
        // ok: php-laravel-open-redirect
        $d = redirect()->back();
        // ok: php-laravel-open-redirect
        $e = redirect('/search?q=' . urlencode($request->input('q')));
        // ok: php-laravel-open-redirect
        $f = redirect()->to(config('app.url') . '/home');
        // ok: php-laravel-open-redirect
        $g = redirect()->away("https://www.dropbox.com/oauth2/authorize?client_id={$request->route('key')}&response_type=code");
        // ok: php-laravel-open-redirect
        $h = redirect()->away('myapp://confirm/' . $request->input('token'));
        return [$a, $b, $c, $d, $e, $f, $g, $h];
    }

    public function sameOrigin(Request $request)
    {
        $returnUrl = $request->input('return_url');
        $intended = parse_url($returnUrl);
        if (($intended['host'] ?? '') !== parse_url(url('/'), PHP_URL_HOST)) {
            return redirect('/');
        }
        // ok: php-laravel-open-redirect
        return redirect($returnUrl);
    }
}

Route::get('/go/{target}', function ($target) {
    // ruleid: php-laravel-open-redirect
    return redirect()->away($target);
});

// ---- Adversarial cases ----
class Adv5LaravelController
{
  function adv5_la8(Request $request) {
    // ruleid: php-laravel-open-redirect
    return redirect($request->input('next')); }
  function adv5_la9(Request $request) {
    // ok: php-laravel-open-redirect
    return redirect()->route('home', ['q' => $request->input('q')]); }
  function adv5_la10(Request $request) {
    // ruleid: php-laravel-open-redirect
    return redirect()->away($request->query('url')); }
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait LaravelOpenRedirectFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-laravel-open-redirect
        return redirect($v);
    }
}

class LaravelOpenRedirectFlowController
{
    use LaravelOpenRedirectFlowTrait;

    private LaravelOpenRedirectFlowService $service;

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
        // ruleid: php-laravel-open-redirect
        return redirect($v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-laravel-open-redirect
        return redirect($v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-laravel-open-redirect
        return redirect($v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-laravel-open-redirect
        return redirect($v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        LaravelOpenRedirectFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-laravel-open-redirect
        return redirect($v);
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

class LaravelOpenRedirectFlowService
{
    public function run($v)
    {
        // ruleid: php-laravel-open-redirect
        return redirect($v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-laravel-open-redirect
        return redirect($v);
    }

    public function runChecked($v)
    {
        // ok: php-laravel-open-redirect
        return redirect($v);
    }
}

function laravel_open_redirect_flow_function($v)
{
    // ruleid: php-laravel-open-redirect
    return redirect($v);
}

laravel_open_redirect_flow_function($_POST['value']);

// A redirect to a local path that the code writes itself, with a request value
// appended, stays on the site.
class OpenRedirectLocalPathFlowController extends Controller
{
    public function reset(Request $request)
    {
        if ($request->input('token') === '') {
            return $this->failed($request, $request->input('token'));
        }
        return $this->leave($request->input('next'));
    }

    protected function failed(Request $request, string $token)
    {
        // ok: php-laravel-open-redirect
        return redirect("/password/reset/{$token}");
    }

    protected function leave(string $next)
    {
        // ruleid: php-laravel-open-redirect
        return redirect($next);
    }
}

// A middleware redirects to the path of the request through the injected
// redirector: "//host/path" sends the browser to another host.
class RedirectHostnameActions
{
    public function handle(Request $request, Closure $next)
    {
        if (!$request->secure()) {
            // ruleid: php-laravel-open-redirect
            return $this->redirect->secure($request->getRequestUri());
        }
        return $next($request);
    }

    public function handleTrimmed(Request $request, Closure $next)
    {
        if (!$request->secure()) {
            // ok: php-laravel-open-redirect
            return $this->redirect->secure(ltrim($request->getRequestUri(), '/'));
        }
        return $next($request);
    }

    public function handleNext(Request $request)
    {
        // ruleid: php-laravel-open-redirect
        return $this->redirect->to($request->input('next'));
    }
}

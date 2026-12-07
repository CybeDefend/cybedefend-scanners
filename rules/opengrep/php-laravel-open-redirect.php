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

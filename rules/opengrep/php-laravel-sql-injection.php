<?php
// Annotated test file for php-laravel-sql-injection. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

class ReportController
{
    public function search(Request $request)
    {
        $term = $request->input('q');
        // ruleid: php-laravel-sql-injection
        $rows = DB::select("SELECT * FROM posts WHERE title LIKE '%$term%'");
        // ruleid: php-laravel-sql-injection
        $users = DB::table('users')->whereRaw("name = '" . $request->query('name') . "'")->get();
        // ruleid: php-laravel-sql-injection
        $posts = Post::whereRaw('status = ' . $request->status)->get();
        // ruleid: php-laravel-sql-injection
        $sorted = Post::query()->orderByRaw($request->get('sort') . ' DESC')->get();
        return [$rows, $users, $posts, $sorted];
    }

    public function stats()
    {
        $col = request('column');
        // ruleid: php-laravel-sql-injection
        $q = DB::table('orders')->select(DB::raw("SUM($col) as total"));
        // ruleid: php-laravel-sql-injection
        DB::statement('ANALYZE TABLE ' . request()->input('table'));
        // ruleid: php-laravel-sql-injection
        DB::connection('reporting')->select('SELECT * FROM t WHERE c = ' . $_GET['c']);
        return $q;
    }

    public function safe(Request $request)
    {
        // ok: php-laravel-sql-injection
        $a = DB::select('SELECT * FROM posts WHERE title LIKE ?', ['%' . $request->input('q') . '%']);
        // ok: php-laravel-sql-injection
        $b = DB::table('users')->where('name', $request->query('name'))->get();
        // ok: php-laravel-sql-injection
        $c = Post::whereRaw('status = ?', [$request->status])->get();
        // ok: php-laravel-sql-injection
        $d = DB::table('orders')->selectRaw('SUM(amount) as total')->where('user_id', $request->user()->id)->get();
        // ok: php-laravel-sql-injection
        $e = Post::whereRaw('id = ' . (int) $request->input('id'))->get();
        $allowed = ['name', 'created_at'];
        $sort = $request->input('sort');
        if (!in_array($sort, $allowed, true)) {
            $sort = 'created_at';
        }
        // ok: php-laravel-sql-injection
        $f = Post::query()->orderByRaw($sort . ' DESC')->get();
        return [$a, $b, $c, $d, $e, $f];
    }

    public function fromConfig()
    {
        // ok: php-laravel-sql-injection
        return DB::select('SELECT * FROM ' . config('reports.table'));
    }
}

Route::get('/users/{id}', function ($id) {
    // ruleid: php-laravel-sql-injection
    return DB::select("SELECT * FROM users WHERE id = $id");
});

Route::get('/posts/{slug}', function (string $slug) {
    // ok: php-laravel-sql-injection
    return DB::select('SELECT * FROM posts WHERE slug = ?', [$slug]);
});

// ---- Adversarial cases ----
class Adv5LaravelController
{
  function adv5_la1(Request $request) {
    // ruleid: php-laravel-sql-injection
    return DB::select("SELECT * FROM users WHERE name = '" . $request->input('name') . "'"); }
  function adv5_la2(Request $request) {
    // ok: php-laravel-sql-injection
    return DB::select("SELECT * FROM users WHERE name = ?", [$request->input('name')]); }
  function adv5_la3(Request $request) {
    // ruleid: php-laravel-sql-injection
    return User::whereRaw("name = '{$request->name}'")->get(); }
  function adv5_la4(Request $request) {
    // ruleid: php-laravel-sql-injection
    return User::orderByRaw($request->get('sort'))->get(); }
  function adv5_la5(Request $request) {
    // ok: php-laravel-sql-injection
    return User::where('name', $request->input('name'))->get(); }
  function adv5_la7(Request $request) {
    // ok: php-laravel-sql-injection
    return User::whereRaw('name = ?', [$request->name])->get(); }
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait LaravelSqlInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }
}

class LaravelSqlInjectionFlowController
{
    use LaravelSqlInjectionFlowTrait;

    private LaravelSqlInjectionFlowService $service;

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
        // ruleid: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        LaravelSqlInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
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

class LaravelSqlInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }

    public static function runStatic($v)
    {
        // ruleid: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }

    public function runChecked($v)
    {
        // ok: php-laravel-sql-injection
        DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
    }
}

function laravel_sql_injection_flow_function($v)
{
    // ruleid: php-laravel-sql-injection
    DB::select("SELECT * FROM posts WHERE title LIKE '%$v%'");
}

laravel_sql_injection_flow_function($_POST['value']);

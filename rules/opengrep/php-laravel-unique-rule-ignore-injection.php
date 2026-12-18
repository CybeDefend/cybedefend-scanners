<?php
// Annotated test file for php-laravel-unique-rule-ignore-injection. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

class UserController
{
    public function update(Request $request)
    {
        $request->validate([
            // ruleid: php-laravel-unique-rule-ignore-injection
            'email' => ['required', Rule::unique('users')->ignore($request->input('id'))],
            // ruleid: php-laravel-unique-rule-ignore-injection
            'name' => ['required', Rule::unique('users', 'name')->where('active', 1)->ignore($request->user_id, 'id')],
            // ruleid: php-laravel-unique-rule-ignore-injection
            'slug' => 'required|unique:posts,slug,' . $request->input('post_id'),
        ]);
    }

    public function updateSafe(Request $request)
    {
        $user = $request->user();
        $request->validate([
            // ok: php-laravel-unique-rule-ignore-injection
            'email' => ['required', Rule::unique('users')->ignore($user->id)],
            // ok: php-laravel-unique-rule-ignore-injection
            'name' => ['required', Rule::unique('users')->ignore($user)],
            // ok: php-laravel-unique-rule-ignore-injection
            'slug' => 'required|unique:posts,slug,' . $user->id,
            // ok: php-laravel-unique-rule-ignore-injection
            'code' => 'required|unique:coupons,code',
            // ok: php-laravel-unique-rule-ignore-injection
            'title' => ['required', Rule::unique('posts')->ignore((int) $request->input('id'))],
        ]);
    }
}

// ---- Adversarial cases ----
class Adv5LaravelController
{
  function adv5_la16(Request $request) {
    // ruleid: php-laravel-unique-rule-ignore-injection
    return ['email' => Rule::unique('users')->ignore($request->input('id'))]; }
  function adv5_la17(Request $request) {
    // ok: php-laravel-unique-rule-ignore-injection
    return ['email' => Rule::unique('users')->ignore($request->user()->id)]; }
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait LaravelUniqueRuleIgnoreInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }
}

class LaravelUniqueRuleIgnoreInjectionFlowController
{
    use LaravelUniqueRuleIgnoreInjectionFlowTrait;

    private LaravelUniqueRuleIgnoreInjectionFlowService $service;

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
        // ruleid: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        LaravelUniqueRuleIgnoreInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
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

class LaravelUniqueRuleIgnoreInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }

    public function runChecked($v)
    {
        // ok: php-laravel-unique-rule-ignore-injection
        Rule::unique('users')->ignore($v);
    }
}

function laravel_unique_rule_ignore_injection_flow_function($v)
{
    // ruleid: php-laravel-unique-rule-ignore-injection
    Rule::unique('users')->ignore($v);
}

laravel_unique_rule_ignore_injection_flow_function($_POST['value']);

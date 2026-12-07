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

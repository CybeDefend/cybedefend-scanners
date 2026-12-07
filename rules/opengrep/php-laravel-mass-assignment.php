<?php
// Annotated test file for php-laravel-mass-assignment. Deliberately vulnerable: do not run.

use App\Models\Post;
use App\Models\User;
use Illuminate\Http\Request;

class UserController
{
    public function store(Request $request)
    {
        // ruleid: php-laravel-mass-assignment
        $user = User::create($request->all());
        // ruleid: php-laravel-mass-assignment
        $user->update($request->all());
        // ruleid: php-laravel-mass-assignment
        $user->forceFill(request()->all())->save();
        // ruleid: php-laravel-mass-assignment
        $post = new Post($request->except(['_token']));
        // ruleid: php-laravel-mass-assignment
        $user->posts()->create($request->all());
        return [$user, $post];
    }

    public function storeSafe(Request $request)
    {
        $data = $request->validate(['name' => 'required', 'email' => 'required|email']);
        // ok: php-laravel-mass-assignment
        $user = User::create($data);
        // ok: php-laravel-mass-assignment
        $user->update($request->validated());
        // ok: php-laravel-mass-assignment
        $user->fill($request->only(['name', 'email']));
        // ok: php-laravel-mass-assignment
        $post = Post::create(['title' => $request->input('title'), 'user_id' => $request->user()->id]);
        // ok: php-laravel-mass-assignment
        $all = $request->all();
        // ok: php-laravel-mass-assignment
        $validator = Validator::make($request->all(), ['email' => 'required|email']);
        // ok: php-laravel-mass-assignment
        $created = $this->create($request->all());
        return [$user, $post, $all];
    }
}

// ---- Adversarial cases ----
class Adv5LaravelController
{
  function adv5_la11(Request $request) {
    // ruleid: php-laravel-mass-assignment
    return User::create($request->all()); }
  function adv5_la12(Request $request) {
    // ok: php-laravel-mass-assignment
    return User::create($request->only(['name', 'email'])); }
  function adv5_la13(Request $request) {
    // ok: php-laravel-mass-assignment
    return User::create($request->validated()); }
  function adv5_la14(Request $request, User $user) {
    // ruleid: php-laravel-mass-assignment
    $user->forceFill($request->all())->save(); }
  function adv5_la15(Request $request, User $user) {
    // ruleid: php-laravel-mass-assignment
    $user->update($request->all()); }
}

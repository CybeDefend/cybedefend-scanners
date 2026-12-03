<?php
// Annotated test file for php-tainted-mongodb-injection. Deliberately vulnerable: do not run.

use MongoDB\BSON\ObjectId;
use MongoDB\Client;

function login(Client $client)
{
    $collection = $client->app->users;
    // ruleid: php-tainted-mongodb-injection
    $user = $collection->findOne(['username' => $_POST['username'], 'password' => $_POST['password']]);
    return $user !== null;
}

function search($db)
{
    $status = $_GET['status'];
    // ruleid: php-tainted-mongodb-injection
    return $db->orders->find(['status' => $status])->toArray();
}

function whole_body($collection)
{
    $filter = json_decode(file_get_contents('php://input'), true);
    // ruleid: php-tainted-mongodb-injection
    return $collection->find($filter)->toArray();
}

function where_clause($collection)
{
    $min = $_GET['min'];
    // ruleid: php-tainted-mongodb-injection
    return $collection->find(['$where' => "this.total > $min"])->toArray();
}

function laravel(\Illuminate\Http\Request $request, $mongoCollection)
{
    // ruleid: php-tainted-mongodb-injection
    return $mongoCollection->countDocuments(['email' => $request->input('email')]);
}

function or_clause($collection)
{
    // ruleid: php-tainted-mongodb-injection
    return $collection->findOne(['$or' => [['email' => $_POST['login']], ['name' => 'x']]]);
}

function cast($collection)
{
    // ok: php-tainted-mongodb-injection
    $user = $collection->findOne(['username' => (string) $_POST['username'], 'password' => strval($_POST['password'])]);
    // ok: php-tainted-mongodb-injection
    $doc = $collection->findOne(['_id' => new ObjectId($_GET['id'])]);
    // ok: php-tainted-mongodb-injection
    $n = $collection->countDocuments(['age' => (int) $_GET['age']]);
    return [$user, $doc, $n];
}

function checked($collection)
{
    $name = $_POST['username'];
    if (!is_string($name)) {
        http_response_code(400);
        exit;
    }
    // ok: php-tainted-mongodb-injection
    return $collection->findOne(['username' => $name]);
}

function symfony_scalar(\Symfony\Component\HttpFoundation\Request $request, $collection)
{
    // InputBag::get() only returns scalars: no operator can come in.
    // ok: php-tainted-mongodb-injection
    return $collection->findOne(['username' => $request->request->get('username')]);
}

function eq_operator($collection)
{
    // ok: php-tainted-mongodb-injection
    return $collection->findOne(['username' => ['$eq' => $_POST['username']]]);
}

function constant_where($collection)
{
    // ok: php-tainted-mongodb-injection
    return $collection->find(['$where' => 'this.a > this.b'])->toArray();
}

function not_mongo($repository)
{
    // ok: php-tainted-mongodb-injection
    return $repository->find($_GET['id']);
}

// ---- Adversarial cases ----
function adv5_mg1($collection) {
  // ruleid: php-tainted-mongodb-injection
  return $collection->find(['user' => $_POST['user'], 'pass' => $_POST['pass']]); }
function adv5_mg2($collection) {
  // ok: php-tainted-mongodb-injection
  return $collection->find(['user' => (string) $_POST['user']]); }
function adv5_mg3($collection) {
  // ruleid: php-tainted-mongodb-injection
  return $collection->find(['$where' => "this.name == '" . $_GET['n'] . "'"]); }
function adv5_mg4($collection) {
  // ok: php-tainted-mongodb-injection
  return $collection->find(['user' => ['$eq' => $_POST['user']]]); }

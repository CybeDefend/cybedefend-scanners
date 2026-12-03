<?php
// Annotated test file for php-tainted-open-redirect. Deliberately vulnerable: do not run.

function afterLogin()
{
    $next = $_GET['next'];
    // ruleid: php-tainted-open-redirect
    header('Location: ' . $next);
    // ruleid: php-tainted-open-redirect
    header("Location: {$_POST['return_to']}", true, 302);
    // ruleid: php-tainted-open-redirect
    header('location:' . $_SERVER['HTTP_REFERER']);
    exit;
}

function wordpress()
{
    // ruleid: php-tainted-open-redirect
    wp_redirect($_REQUEST['redirect_to']);
    // ruleid: php-tainted-open-redirect
    wp_redirect(remove_query_arg('msg', wp_unslash($_GET['back'])));
    // ok: php-tainted-open-redirect
    wp_safe_redirect($_REQUEST['redirect_to']);
    // ok: php-tainted-open-redirect
    wp_redirect(admin_url('edit.php?post_type=' . $_GET['post_type']));
    // ok: php-tainted-open-redirect
    wp_redirect(wp_validate_redirect($_GET['back'], home_url()));
    exit;
}

function safe()
{
    // ok: php-tainted-open-redirect
    header('Location: /search?q=' . urlencode($_GET['q']));
    // ok: php-tainted-open-redirect
    header('Location: /items/' . (int) $_GET['id']);
    // ok: php-tainted-open-redirect
    header('X-Request-Id: ' . $_SERVER['HTTP_X_REQUEST_ID']);
    $allowed = ['/home', '/account'];
    $next = $_GET['next'];
    if (!in_array($next, $allowed, true)) {
        $next = '/home';
    }
    // ok: php-tainted-open-redirect
    header('Location: ' . $next);
    // ok: php-tainted-open-redirect
    header('Location: ' . BASE_URL . '/login');
    // ok: php-tainted-open-redirect
    wp_redirect(remove_query_arg(['_wpnonce'], wp_unslash($_SERVER['REQUEST_URI'])));
    // ok: php-tainted-open-redirect
    header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']);
}

// Slim / PSR-7, Drupal and Yii redirects.
function psr7_redirect($request, $response)
{
    $next = $request->getQueryParams()['next'];
    // ruleid: php-tainted-open-redirect
    return $response->withHeader('Location', $next)->withStatus(302);
}

function psr7_redirect_slim3($request, $response)
{
    // ruleid: php-tainted-open-redirect
    return $response->withRedirect($request->getParam('return'));
}

function psr7_redirect_fixed($request, $response)
{
    // ok: php-tainted-open-redirect
    return $response->withHeader('Location', '/dashboard')->withStatus(302);
    // ok: php-tainted-open-redirect
    return $response->withHeader('X-Next', $request->getQueryParams()['next']);
}

function drupal_trusted_redirect()
{
    $dest = \Drupal::request()->query->get('destination');
    // ruleid: php-tainted-open-redirect
    return new TrustedRedirectResponse($dest);
}

function yii_redirect()
{
    // ruleid: php-tainted-open-redirect
    return Yii::$app->response->redirect(Yii::$app->request->get('url'));
}

function wp_safe_redirect_is_fine()
{
    // ok: php-tainted-open-redirect
    wp_safe_redirect(wp_unslash($_GET['redirect_to']));
}

// ---- Adversarial cases ----
function adv5_r1() {
  // ruleid: php-tainted-open-redirect
  header('Location: ' . $_GET['next']); }
function adv5_r2() {
  // ok: php-tainted-open-redirect
  header('Location: /account?tab=' . urlencode($_GET['tab'])); }
function adv5_r4() {
  // ok: php-tainted-open-redirect
  $n = $_GET['next']; if (!in_array($n, ['/a', '/b'], true)) { $n = '/'; } header("Location: $n"); }
function adv5_r5() {
  // ruleid: php-tainted-open-redirect
  $n = $_GET['next'] ?? '/'; header("Location: " . $n, true, 302); }
function adv5_r6() {
  // ok: php-tainted-open-redirect
  wp_safe_redirect($_GET['next']); }
function adv5_r7() {
  // ruleid: php-tainted-open-redirect
  wp_redirect($_GET['next']); }

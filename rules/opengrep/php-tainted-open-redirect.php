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

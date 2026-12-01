<?php
// Annotated test file for php-tainted-xss. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;

function greet()
{
    $name = $_GET['name'];
    // ruleid: php-tainted-xss
    echo 'Hello ' . $name;
    // ruleid: php-tainted-xss
    echo "<p>Search: {$_GET['q']}</p>";
    // ruleid: php-tainted-xss
    print($_POST['comment']);
    // ruleid: php-tainted-xss
    printf('<a href="%s">back</a>', $_SERVER['HTTP_REFERER']);
    // ruleid: php-tainted-xss
    die('Unknown user ' . $_REQUEST['user']);
}
?>
<!-- ruleid: php-tainted-xss -->
<form action="<?php echo $_SERVER['PHP_SELF']; ?>" method="post"></form>
<!-- ok: php-tainted-xss -->
<form action="<?php echo htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES, 'UTF-8'); ?>" method="post"></form>
<?php

class SearchController
{
    public function symfony(\Symfony\Component\HttpFoundation\Request $request)
    {
        $q = $request->query->get('q');
        // ruleid: php-tainted-xss
        return new Response('<h1>Results for ' . $q . '</h1>');
    }

    public function laravel(Request $request)
    {
        // ruleid: php-tainted-xss
        return response('<h1>' . $request->input('title') . '</h1>');
    }

    public function safe(Request $request)
    {
        $q = $request->query('q');
        // ok: php-tainted-xss
        echo htmlspecialchars($q, ENT_QUOTES, 'UTF-8');
        // ok: php-tainted-xss
        echo 'Page ' . (int) $_GET['page'];
        // ok: php-tainted-xss
        echo e($request->input('name'));
        // ok: php-tainted-xss
        echo '<a href="?q=' . urlencode($q) . '">next</a>';
        // ok: php-tainted-xss
        echo json_encode(['q' => $q]);
        // ok: php-tainted-xss
        return new JsonResponse(['q' => $q]);
    }

    public function plainText(\Symfony\Component\HttpFoundation\Request $request)
    {
        // ok: php-tainted-xss
        return new Response($request->query->get('q'), 200, ['Content-Type' => 'text/plain']);
    }

    public function notRequest($user)
    {
        // ok: php-tainted-xss
        echo $user->getName();
        // ok: php-tainted-xss
        echo strtoupper(get_bloginfo('name'));
    }

    public function requestObject()
    {
        // ok: php-tainted-xss
        $this->request->setContent(json_encode(['q' => 1]) . $this->request->getContent());
        $first = trim($_GET['name']);
        // ok: php-tainted-xss
        echo trim('  constant  ');
        // ruleid: php-tainted-xss
        echo trim($first);
        // ruleid: php-tainted-xss
        echo trim(strtolower(urldecode($_GET['q'])));
        // ok: php-tainted-xss
        echo trim(sanitize_key(wp_unslash($_GET['key'])));
        // ok: php-tainted-xss
        echo strtoupper(get_option('blogname'));
    }

    public function viaHelper()
    {
        // ok: php-tainted-xss
        echo format_title($_GET['t']);
    }
}

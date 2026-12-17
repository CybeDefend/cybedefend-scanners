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

// WordPress REST callback echoing a parameter.
function wp_rest_echo(WP_REST_Request $request)
{
    // ruleid: php-tainted-xss
    echo '<h1>' . $request->get_param('title') . '</h1>';
    // ok: php-tainted-xss
    echo '<h1>' . esc_html($request->get_param('title')) . '</h1>';
}

// Drupal: Markup::create() marks a string as already safe.
function drupal_build($form_state)
{
    $name = $form_state->getValue('name');
    // ruleid: php-tainted-xss
    $build['greeting'] = ['#markup' => Markup::create('Hello ' . $name)];
    // ok: php-tainted-xss
    $build['plain'] = ['#plain_text' => 'Hello ' . $name];
    // ok: php-tainted-xss
    $build['safe'] = ['#markup' => Markup::create('<p>' . Html::escape($name) . '</p>')];
    return $build;
}

// Slim / PSR-7 response body.
function slim_hello($request, $response)
{
    $name = $request->getQueryParams()['name'];
    // ruleid: php-tainted-xss
    $response->getBody()->write("<p>Hello $name</p>");
    // ok: php-tainted-xss
    $response->getBody()->write('<p>Hello ' . htmlspecialchars($name, ENT_QUOTES) . '</p>');
    return $response;
}

// CodeIgniter output class.
class CiPage
{
    public function show()
    {
        // ruleid: php-tainted-xss
        $this->output->set_output('<div>' . $this->input->get('msg') . '</div>');
        // ok: php-tainted-xss
        $this->output->set_output('<div>' . html_escape($this->input->get('msg')) . '</div>');
    }
}

// WordPress query vars: WP_Query turns the core date and ID vars into numbers.
function wp_archive_heading()
{
    $year = get_query_var('year');
    // ok: php-tainted-xss
    echo '<h2>' . $year . '</h2>';
    $color = get_query_var('acme_color');
    // ruleid: php-tainted-xss
    echo '<h2>' . $color . '</h2>';
}

// ---- Adversarial cases ----
function adv5_x1() {
  // ruleid: php-tainted-xss
  echo "Hello " . $_GET['name']; }
function adv5_x2() {
  // ok: php-tainted-xss
  echo "Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8'); }
function adv5_x3() {
  // ruleid: php-tainted-xss
  print("<a href='" . $_GET['u'] . "'>x</a>"); }
function adv5_x4() {
  // ruleid: php-tainted-xss
  printf("<b>%s</b>", $_POST['n']); }
function adv5_x5() {
  // ok: php-tainted-xss
  echo json_encode(['n' => $_GET['n']]); }
function adv5_x6() {
  // ok: php-tainted-xss
  echo intval($_GET['n']); }
function adv5_x7() {
  // ruleid: php-tainted-xss
  die("Invalid value: " . $_GET['v']); }
function adv5_x8() {
  // ok: php-tainted-xss
  echo strip_tags($_GET['n']); }
function adv5_x9() {
  // ruleid: php-tainted-xss
  ?><input value="<?= $_GET['q'] ?>"><?php }
function adv5_x11() {
  // ok: php-tainted-xss
  echo esc_attr($_GET['q']); }
function adv5_x12() {
  // ruleid: php-tainted-xss
  echo sprintf('<p>%s</p>', $_COOKIE['c']); }
function adv5_xss1() {
  // ok: php-tainted-xss
  echo "<input value='" . h($_GET['q']) . "'>"; }
function adv5_typed_tool_result(Request $request) {
  // ok: php-tainted-xss
  return Response::make(Response::error(trans('tool.username_taken', ['username' => $request->get('username')])));
}
function adv5_html_response(Request $request) {
  // ruleid: php-tainted-xss
  return Response::make('<p>Unknown user ' . $request->get('username') . '</p>');
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedXssFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-xss
        echo 'Hello ' . $v;
    }
}

class TaintedXssFlowController
{
    use TaintedXssFlowTrait;

    private TaintedXssFlowService $service;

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
        // ruleid: php-tainted-xss
        echo 'Hello ' . $v;
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-xss
        echo 'Hello ' . $v;
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-xss
        echo 'Hello ' . $v;
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-xss
        echo 'Hello ' . $v;
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedXssFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-xss
        echo 'Hello ' . $v;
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

class TaintedXssFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-xss
        echo 'Hello ' . $v;
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-xss
        echo 'Hello ' . $v;
    }

    public function runChecked($v)
    {
        // ok: php-tainted-xss
        echo 'Hello ' . $v;
    }
}

function tainted_xss_flow_function($v)
{
    // ruleid: php-tainted-xss
    echo 'Hello ' . $v;
}

tainted_xss_flow_function($_POST['value']);

// October CMS / Winter CMS partial: get() reads the query string.
?>
<!-- ruleid: php-tainted-xss -->
<input name="search" value="<?= get('search') ?>" type="text">
<!-- ok: php-tainted-xss -->
<input name="search" value="<?= e(get('search')) ?>" type="text">
<?php
// WordPress: add_query_arg() without a URL argument returns the current request URL.
function xss_wp_pagination_link()
{
    // ruleid: php-tainted-xss
    echo '<a href="' . add_query_arg('paged', 2) . '">Next</a>';
    // ruleid: php-tainted-xss
    echo '<a href="' . remove_query_arg('filter') . '">Reset</a>';
    // ok: php-tainted-xss
    echo '<a href="' . esc_url(add_query_arg('paged', 2)) . '">Next</a>';
    // ok: php-tainted-xss
    echo '<a href="' . add_query_arg('paged', 2, admin_url('edit.php')) . '">Next</a>';
}

// Roundcube: input helper and its HTML-escaping helper.
function xss_roundcube_host()
{
    // ruleid: php-tainted-xss
    echo '<p>Connecting to ' . rcube_utils::get_input_value('_host', rcube_utils::INPUT_POST) . '</p>';
    // ok: php-tainted-xss
    echo '<p>Connecting to ' . rcube::Q($_POST['_host']) . '</p>';
}

// A group captured with a wildcard is a piece of the subject; a group of
// digits followed by a wildcard outside it is not.
function xss_preg_match_groups()
{
    preg_match('/([0-9]+\.[0-9.]+).*$/', $_GET['oldver'], $version);
    // ok: php-tainted-xss
    echo "<input type='hidden' name='oldver' value='" . $version[1] . "' />";
    preg_match('#^/page/(.+)$#', $_GET['path'], $page);
    // todoruleid: php-tainted-xss
    echo "<h1>" . $page[1] . "</h1>";
}

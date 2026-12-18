<?php
// Annotated test file for php-tainted-sql-injection. Deliberately vulnerable: do not run.

function byId(PDO $pdo)
{
    $id = $_GET['id'];
    // ruleid: php-tainted-sql-injection
    return $pdo->query("SELECT * FROM users WHERE id = $id");
}

function byName(mysqli $db)
{
    $name = $_POST['name'];
    $sql = "SELECT * FROM users WHERE name = '" . $name . "'";
    // ruleid: php-tainted-sql-injection
    $r1 = $db->query($sql);
    // ruleid: php-tainted-sql-injection
    $r2 = mysqli_query($db, $sql);
    // ruleid: php-tainted-sql-injection
    $stmt = $db->prepare(sprintf("SELECT * FROM users WHERE name = '%s'", $name));
    return [$r1, $r2, $stmt];
}

function search($conn)
{
    $q = trim($_REQUEST['q']);
    // ruleid: php-tainted-sql-injection
    pg_query($conn, "SELECT * FROM items WHERE title LIKE '%{$q}%'");
    // ruleid: php-tainted-sql-injection
    pg_query("DELETE FROM items WHERE owner = '$q'");
}

function wordpress()
{
    global $wpdb;
    $status = $_GET['status'];
    // ruleid: php-tainted-sql-injection
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_status = '$status'");
    // ruleid: php-tainted-sql-injection
    $bad = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_name = '$status' AND ID = %d", 1));
    // ok: php-tainted-sql-injection
    $safe = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_status = %s", $status));
    // ok: php-tainted-sql-injection
    $also = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $wpdb->posts WHERE ID = %d", $_GET['id']));
    return [$rows, $safe, $also];
}

function symfonyRequest(\Symfony\Component\HttpFoundation\Request $request, PDO $pdo)
{
    $sort = $request->query->get('sort');
    // ruleid: php-tainted-sql-injection
    return $pdo->exec('DELETE FROM logs ORDER BY ' . $sort);
}

function boundParameters(PDO $pdo, mysqli $db)
{
    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
    // ok: php-tainted-sql-injection
    $stmt->execute([$_POST['email']]);
    $m = $db->prepare('SELECT * FROM users WHERE name = ?');
    $m->bind_param('s', $_POST['name']);
    // ok: php-tainted-sql-injection
    $m->execute();
    // ok: php-tainted-sql-injection
    pg_query_params($db, 'SELECT * FROM t WHERE id = $1', [$_GET['id']]);
}

function castsAndEscapes(PDO $pdo, mysqli $db)
{
    $id = (int) $_GET['id'];
    // ok: php-tainted-sql-injection
    $pdo->query("SELECT * FROM users WHERE id = $id");
    // ok: php-tainted-sql-injection
    $pdo->query('SELECT * FROM users WHERE id = ' . intval($_GET['id']));
    // ok: php-tainted-sql-injection
    $pdo->query('SELECT * FROM users WHERE name = ' . $pdo->quote($_GET['name']));
    $name = mysqli_real_escape_string($db, $_POST['name']);
    // ok: php-tainted-sql-injection
    $db->query("SELECT * FROM users WHERE name = '$name'");
    $ids = implode(',', array_map('intval', $_POST['ids']));
    // ok: php-tainted-sql-injection
    $db->query("SELECT * FROM users WHERE id IN ($ids)");
}

function allowlistedColumn(PDO $pdo)
{
    $columns = ['name' => 'name', 'date' => 'created_at'];
    $sort = $_GET['sort'];
    // ok: php-tainted-sql-injection
    $column = $columns[$sort] ?? 'created_at';
    // ok: php-tainted-sql-injection
    return $pdo->query("SELECT * FROM posts ORDER BY $column");
}

function notRequestData(PDO $pdo, array $config)
{
    // ok: php-tainted-sql-injection
    $pdo->query('SELECT * FROM ' . $config['table']);
    // ok: php-tainted-sql-injection
    $pdo->query('SELECT 1');
}

function lookalikes(\Symfony\Component\HttpFoundation\Request $request, $wpQuery)
{
    // ok: php-tainted-sql-injection
    $page = $request->query->get('page');
    // ok: php-tainted-sql-injection
    $wpQuery->query(['s' => $_GET['s']]);
    return $page;
}

function runQuery(PDO $pdo, $where)
{
    // ruleid: php-tainted-sql-injection
    return $pdo->query('SELECT * FROM t WHERE ' . $where);
}

function caller(PDO $pdo)
{
    // Cross-function flows are not followed (intraprocedural analysis).
    return runQuery($pdo, $_GET['where']);
}

// WordPress: REST callbacks, query vars and the esc_sql() trap.
function wp_rest_search(WP_REST_Request $request)
{
    global $wpdb;
    $term = $request->get_param('term');
    // ruleid: php-tainted-sql-injection
    $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title LIKE '%$term%'");
    // ok: php-tainted-sql-injection
    $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_title LIKE %s", '%' . $wpdb->esc_like($term) . '%'));
    $body = $request->get_json_params();
    // ruleid: php-tainted-sql-injection
    $wpdb->query("DELETE FROM {$wpdb->prefix}acme WHERE slug = '" . $body['slug'] . "'");
}

function wp_query_var_lookup()
{
    global $wpdb;
    $city = get_query_var('city');
    // ruleid: php-tainted-sql-injection
    return $wpdb->get_var("SELECT id FROM {$wpdb->prefix}cities WHERE name = '$city'");
}

function wp_esc_sql_contexts()
{
    global $wpdb;
    // esc_sql() escapes quotes only: an unquoted number position stays injectable.
    // ruleid: php-tainted-sql-injection
    $wpdb->get_row("SELECT * FROM {$wpdb->users} WHERE ID = " . esc_sql($_GET['id']));
    // ruleid: php-tainted-sql-injection
    $wpdb->get_results("SELECT * FROM t WHERE a = '" . esc_sql($_GET['a']) . "' AND b = " . esc_sql($_GET['b']));
    // ok: php-tainted-sql-injection
    $wpdb->get_row("SELECT * FROM {$wpdb->users} WHERE user_login = '" . esc_sql($_GET['login']) . "'");
    // ok: php-tainted-sql-injection
    $wpdb->get_row("SELECT * FROM {$wpdb->users} WHERE ID = " . absint($_GET['id']));
    // ok: php-tainted-sql-injection
    $wpdb->get_row("SELECT * FROM t WHERE id = " . esc_sql(get_option('acme_default_id')));
}

// Drupal
function drupal_legacy_lookup()
{
    $name = \Drupal::request()->query->get('name');
    // ruleid: php-tainted-sql-injection
    db_query("SELECT nid FROM {node} WHERE title = '" . $name . "'");
    // ok: php-tainted-sql-injection
    db_query("SELECT nid FROM {node} WHERE title = :title", [':title' => $name]);
}

class DrupalReportForm
{
    public function submitForm(array &$form, $form_state)
    {
        $type = $form_state->getValue('type');
        // ruleid: php-tainted-sql-injection
        $this->database->query("SELECT * FROM {node_field_data} WHERE type = '$type'");
        // ok: php-tainted-sql-injection
        $this->database->query("SELECT * FROM {node_field_data} WHERE type = :type", [':type' => $type]);
    }
}

// Yii 2
class YiiPostController
{
    public function actionSearch()
    {
        $q = Yii::$app->request->get('q');
        // ruleid: php-tainted-sql-injection
        Yii::$app->db->createCommand("SELECT * FROM post WHERE title = '$q'")->queryAll();
        // ok: php-tainted-sql-injection
        Yii::$app->db->createCommand('SELECT * FROM post WHERE title = :q', [':q' => $q])->queryAll();
        $tag = Yii::$app->request->getBodyParam('tag');
        // ruleid: php-tainted-sql-injection
        Post::findBySql('SELECT * FROM post WHERE tag = ' . $tag)->all();
    }
}

// CodeIgniter 3 and 4
class CiNews
{
    public function show()
    {
        $slug = $this->input->get('slug');
        // ruleid: php-tainted-sql-injection
        $this->db->query("SELECT * FROM news WHERE slug = '" . $slug . "'");
        // ok: php-tainted-sql-injection
        $this->db->query('SELECT * FROM news WHERE slug = ?', [$slug]);
        // ruleid: php-tainted-sql-injection
        $this->db->simple_query('DELETE FROM news WHERE id = ' . $this->input->post('id'));
    }

    public function view4()
    {
        $id = $this->request->getGet('id');
        // ruleid: php-tainted-sql-injection
        $this->db->query("SELECT * FROM news WHERE id = $id");
        // ok: php-tainted-sql-injection
        $this->db->query('SELECT * FROM news WHERE id = :id:', ['id' => $id]);
    }
}

// CakePHP
class CakeArticlesController
{
    public function index()
    {
        $sort = $this->request->getQuery('sort');
        // ruleid: php-tainted-sql-injection
        $this->connection->query('SELECT * FROM articles ORDER BY ' . $sort);
        $data = $this->request->getData('title');
        // ruleid: php-tainted-sql-injection
        $this->connection->query("SELECT * FROM articles WHERE title = '$data'");
    }
}

// Slim / PSR-7
function slim_route($request, $response, array $args)
{
    $params = $request->getQueryParams();
    // ruleid: php-tainted-sql-injection
    $this->pdo->query("SELECT * FROM items WHERE color = '" . $params['color'] . "'");
    $id = $request->getAttribute('id');
    // ruleid: php-tainted-sql-injection
    $this->pdo->query('SELECT * FROM items WHERE id = ' . $id);
    // Attributes set by middleware (the authenticated user) are not request text.
    $userId = $request->getAttribute('user_id');
    // ok: php-tainted-sql-injection
    $this->pdo->query('SELECT * FROM items WHERE owner = ' . $userId);
    $body = $request->getParsedBody();
    // ok: php-tainted-sql-injection
    $this->pdo->query('SELECT * FROM items WHERE id = ' . (int) $body['id']);
    // Route arguments arrive as a callable parameter (not followed).
    // todoruleid: php-tainted-sql-injection
    $this->pdo->query('SELECT * FROM items WHERE slug = ' . $args['slug']);
}

// ---- Adversarial cases ----
function adv5_sql1($pdo) {
  // ruleid: php-tainted-sql-injection
  $id = $_GET['id']; $pdo->query("SELECT * FROM u WHERE id = $id"); }
function adv5_sql2($pdo) {
  // ok: php-tainted-sql-injection
  $st = $pdo->prepare("SELECT * FROM u WHERE id = ?"); $st->execute([$_GET['id']]); }
function adv5_sql3($mysqli) {
  // ruleid: php-tainted-sql-injection
  $name = $_POST['name']; $mysqli->query(sprintf("SELECT * FROM u WHERE n = '%s'", $name)); }
function adv5_sql4($mysqli) {
  // ok: php-tainted-sql-injection
  $name = $mysqli->real_escape_string($_POST['name']); $mysqli->query("SELECT * FROM u WHERE n = '$name'"); }
function adv5_sql5($pdo) {
  // ok: php-tainted-sql-injection
  $id = (int) $_GET['id']; $pdo->query("SELECT * FROM u WHERE id = $id"); }
function adv5_sql6($pdo) {
  // ok: php-tainted-sql-injection
  $sort = in_array($_GET['sort'], ['name', 'date'], true) ? $_GET['sort'] : 'id'; $pdo->query("SELECT * FROM u ORDER BY $sort"); }
function adv5_sql7($pdo) {
  // ok: php-tainted-sql-injection
  $map = ['n' => 'name', 'd' => 'created']; $col = $map[$_GET['sort']] ?? 'id'; $pdo->query("SELECT * FROM u ORDER BY $col"); }
function adv5_sql8($pdo) {
  // ruleid: php-tainted-sql-injection
  $ids = implode(',', $_POST['ids']); $pdo->exec("DELETE FROM u WHERE id IN ($ids)"); }
function adv5_sql9($pdo) {
  // ok: php-tainted-sql-injection
  $ids = implode(',', array_map('intval', $_POST['ids'])); $pdo->exec("DELETE FROM u WHERE id IN ($ids)"); }
function adv5_sql10($pdo) {
  // ruleid: php-tainted-sql-injection
  $w = []; foreach ($_GET['f'] as $k => $v) { $w[] = "$k = '$v'"; } $pdo->query("SELECT * FROM u WHERE " . implode(' AND ', $w)); }
function adv5_sql11($pdo) {
  // ruleid: php-tainted-sql-injection
  $q = "SELECT * FROM u WHERE 1=1"; if (isset($_GET['n'])) { $q .= " AND n = '" . $_GET['n'] . "'"; } $pdo->query($q); }
function adv5_sql12($pdo) {
  // ruleid: php-tainted-sql-injection
  $st = $pdo->prepare("SELECT * FROM u WHERE n = '" . $_GET['n'] . "'"); $st->execute(); }
function adv5_sql13($pdo) {
  // ok: php-tainted-sql-injection
  $o = strtoupper($_GET['dir']) === 'DESC' ? 'DESC' : 'ASC'; $pdo->query("SELECT * FROM u ORDER BY id $o"); }
function adv5_sql14($pdo) {
  // ok: php-tainted-sql-injection
  switch ($_GET['sort']) { case 'name': $c = 'name'; break; default: $c = 'id'; } $pdo->query("SELECT * FROM u ORDER BY $c"); }
function adv5_sql15($pdo) {
  // ok: php-tainted-sql-injection
  $id = $_GET['id']; if (!ctype_digit($id)) { http_response_code(400); exit; } $pdo->query("SELECT * FROM u WHERE id = $id"); }
function adv5_sql16($pdo) {
  // ok: php-tainted-sql-injection
  $id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT); $pdo->query("SELECT * FROM u WHERE id = $id"); }
function adv5_sql17($pdo) {
  // ruleid: php-tainted-sql-injection
  $id = filter_input(INPUT_GET, 'id'); $pdo->query("SELECT * FROM u WHERE id = $id"); }
function adv5_sql18($wpdb) {
  // ruleid: php-tainted-sql-injection
  $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title = '" . $_GET['t'] . "'"); }
function adv5_sql19($wpdb) {
  // ok: php-tainted-sql-injection
  $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_title = %s", $_GET['t'])); }
function adv5_sql20($conn) {
  // ruleid: php-tainted-sql-injection
  $r = mysqli_query($conn, "SELECT * FROM u WHERE n = '" . $_COOKIE['n'] . "'"); }
function adv5_sql21($pdo) {
  // ok: php-tainted-sql-injection
  $id = intval($_GET['id']); $q = "SELECT * FROM u WHERE id = " . $id; $pdo->query($q); }
function adv5_sql22($pdo) {
  // ok: php-tainted-sql-injection
  $id = $_GET['id'] ?? ''; if (!preg_match('/^[0-9a-f-]{36}$/', $id)) { die(); } $pdo->query("SELECT * FROM u WHERE id = '$id'"); }
function adv5_sql23($pdo) {
  // ok: php-tainted-sql-injection
  $n = $pdo->quote($_GET['n']); $pdo->query("SELECT * FROM u WHERE n = $n"); }
function adv5_sql24($pdo) {
  // ruleid: php-tainted-sql-injection
  extract($_GET); $n = $_GET['n']; $pdo->query("SELECT * FROM u WHERE n = '{$n}'"); }
function adv5_sql25($pdo) {
  // ruleid: php-tainted-sql-injection
  $n = $_GET['n'] ?: 'x'; $pdo->query('SELECT * FROM u WHERE n = "' . $n . '"'); }
function adv5_sql26($db) {
  // ruleid: php-tainted-sql-injection
  $data = json_decode(file_get_contents('php://input'), true); $db->query("SELECT * FROM u WHERE n = '" . $data['n'] . "'"); }
function adv5_sql27($pdo) {
  // ruleid: php-tainted-sql-injection
  $n = trim(strtolower($_GET['n'])); $pdo->query("SELECT * FROM u WHERE n = '$n'"); }
function adv5_sql28($pdo) {
  // ok: php-tainted-sql-injection
  $limit = min(100, max(1, (int) ($_GET['limit'] ?? 10))); $pdo->query("SELECT * FROM u LIMIT $limit"); }
function adv5_sql29($pdo) {
  // ok: php-tainted-sql-injection
  $n = addslashes($_GET['n']); $pdo->query("SELECT * FROM u WHERE n = '$n'"); }
function adv5_xpath_receiver_is_not_sql($xp) {
  // ok: php-tainted-sql-injection
  $xp->query("//user[name='" . $_GET['n'] . "']"); }
function adv5_validated_else_branch($pdo) {
  $id = $_GET['id'];
  if (ctype_digit($id)) {
    // ok: php-tainted-sql-injection
    $pdo->query("SELECT * FROM u WHERE id = $id");
  } else {
    http_response_code(400);
  }
}
function adv5_rejected_then_used_in_else($conn) {
  if (!preg_match('/^\d+$/', $_GET['user_id'])) {
    echo 'Invalid user ID format.';
  } else {
    $id = $_GET['user_id'];
    // ok: php-tainted-sql-injection
    $result = mysqli_query($conn, "SELECT user_id FROM users WHERE user_id = '$id'");
  }
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedSqlInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }
}

class TaintedSqlInjectionFlowController
{
    use TaintedSqlInjectionFlowTrait;

    private TaintedSqlInjectionFlowService $service;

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
        // ruleid: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedSqlInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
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

class TaintedSqlInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }

    public function runChecked($v)
    {
        // ok: php-tainted-sql-injection
        $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
    }
}

function tainted_sql_injection_flow_function($v)
{
    // ruleid: php-tainted-sql-injection
    $this->pdo->query("SELECT * FROM users WHERE name = '$v'");
}

tainted_sql_injection_flow_function($_POST['value']);

// A routed action written without argument types (Symfony annotation), and a
// database service named after the database it fronts.
class SqlPagesApiController
{
    /**
     * @Route("/api/pages/{tag}", methods={"DELETE"})
     */
    public function deletePage($tag, PageManager $pages, int $revision)
    {
        $dbService = $this->getService(DbService::class);
        // ruleid: php-tainted-sql-injection
        $dbService->query("DELETE FROM links WHERE to_tag = '$tag'");
        // ok: php-tainted-sql-injection
        $dbService->query("DELETE FROM links WHERE to_tag = '{$dbService->escape($tag)}'");
        // ok: php-tainted-sql-injection
        $dbService->query("DELETE FROM revisions WHERE id = $revision");
    }

    public function purge($tag)
    {
        $dbService = $this->getService(DbService::class);
        // ok: php-tainted-sql-injection
        $dbService->query("DELETE FROM links WHERE to_tag = '$tag'");
    }
}

// The query runs inside a cast or a counting call: its result is clean, the
// statement it was given is not.
class SqlStopWords
{
    public function sqlAddWord()
    {
        $word = $_POST['word'];
        // ruleid: php-tainted-sql-injection
        return (bool) $this->db->query("INSERT INTO stopwords VALUES('$word')");
    }

    public function sqlCountWord()
    {
        $word = $_POST['word'];
        // ruleid: php-tainted-sql-injection
        return count($this->db->query("SELECT id FROM stopwords WHERE word = '$word'"));
    }

    public function sqlWordById()
    {
        $id = (int) $_POST['id'];
        // ok: php-tainted-sql-injection
        return (bool) $this->db->query("SELECT id FROM stopwords WHERE id = $id");
    }
}

class SqlStopWordsCount
{
    public function sqlCountById()
    {
        // ok: php-tainted-sql-injection
        return count($this->db->query("SELECT id FROM stopwords WHERE id = " . (int) trim($_POST['id'])));
    }
}

// Yii 2 / Craft query builder: a string given to orderBy() or where() is SQL text.
class SqlOrdersTableController extends \yii\web\Controller
{
    public function actionSorted()
    {
        $sort = $this->request->getParam('sort');
        $query = Order::find();
        [$field, $direction] = explode('|', $sort);
        // ruleid: php-tainted-sql-injection
        $query->orderBy($field . ' ' . $direction);
        return $query->all();
    }

    public function actionSearch()
    {
        $term = $this->request->getParam('term');
        // ruleid: php-tainted-sql-injection
        return Order::find()->where("reference LIKE '%" . $term . "%'")->all();
    }

    public function actionSortedChecked()
    {
        $field = $this->request->getParam('sort');
        $query = Order::find();
        if (!in_array($field, ['reference', 'dateOrdered', 'totalPrice'])) {
            $field = 'dateOrdered';
        }
        // ok: php-tainted-sql-injection
        $query->orderBy($field);
        return $query->all();
    }

    public function actionFiltered()
    {
        $status = $this->request->getParam('status');
        $conditions = ['status' => $status];
        // ok: php-tainted-sql-injection
        return Order::find()->where($conditions)->orderBy(['dateOrdered' => SORT_DESC])->all();
    }

    public function actionSortedBothChecked()
    {
        $field = $this->request->getParam('sort');
        $direction = $this->request->getParam('direction');
        $query = Order::find();
        if (!in_array($direction, ['asc', 'desc']) || !in_array($field, ['reference', 'dateOrdered'])) {
            $field = 'dateOrdered';
            $direction = 'desc';
        }
        // Two validations in one condition.
        // ok: php-tainted-sql-injection
        $query->orderBy($field . ' ' . $direction);
        return $query->all();
    }
}

// Request entry points of other frameworks: Joomla, PrestaShop, TYPO3,
// Yii 1, Laminas, WordPress shortcodes, Symfony mapped payloads, Livewire.
class SqlFrameworkInputs
{
    public function sqlJoomla($db)
    {
        $app = JFactory::getApplication();
        $title = $app->input->getString('title');
        // ruleid: php-tainted-sql-injection
        $db->setQuery("SELECT id FROM #__content WHERE title = '" . $title . "'");
        $query = $db->getQuery(true)->select('id')->from('#__content');
        // ruleid: php-tainted-sql-injection
        $query->where('catid = ' . $app->input->get('catid'));
        // ok: php-tainted-sql-injection
        $query->where('alias = ' . $db->quote($app->input->getString('alias')));
        $id = $app->input->getInt('id');
        // ok: php-tainted-sql-injection
        $db->query("SELECT id FROM c WHERE id = $id");
    }

    public function sqlJoomlaLegacy($db)
    {
        $order = JRequest::getVar('order');
        // ruleid: php-tainted-sql-injection
        $db->query("SELECT id FROM c ORDER BY $order");
    }

    public function sqlPrestaShop()
    {
        $ref = Tools::getValue('reference');
        // ruleid: php-tainted-sql-injection
        Db::getInstance()->executeS("SELECT id_order FROM ps_orders WHERE reference = '" . $ref . "'");
        // ok: php-tainted-sql-injection
        Db::getInstance()->executeS("SELECT id_order FROM ps_orders WHERE reference = '" . pSQL(Tools::getValue('reference')) . "'");
    }

    public function sqlTypo3($connection)
    {
        $uid = GeneralUtility::_GP('uid');
        // ruleid: php-tainted-sql-injection
        $connection->query("SELECT * FROM pages WHERE uid = " . $uid);
        // ok: php-tainted-sql-injection
        $connection->query("SELECT * FROM pages WHERE uid = " . (int) GeneralUtility::_GP('uid'));
    }

    public function sqlYii1()
    {
        $name = Yii::app()->request->getParam('name');
        // ruleid: php-tainted-sql-injection
        Yii::app()->db->createCommand("SELECT * FROM user WHERE name = '$name'")->queryAll();
        // ok: php-tainted-sql-injection
        Yii::app()->db->createCommand("SELECT * FROM user WHERE name = :name")->queryAll(true, [':name' => $name]);
    }

    public function sqlLaminas($adapter)
    {
        $slug = $this->params('slug');
        // ruleid: php-tainted-sql-injection
        $adapter->query("SELECT * FROM post WHERE slug = '" . $slug . "'", Adapter::QUERY_MODE_EXECUTE);
        // ok: php-tainted-sql-injection
        $adapter->query("SELECT * FROM post WHERE slug = ?", [$slug]);
    }

    public function sqlMappedPayload(#[MapRequestPayload] SearchPayload $payload, PDO $pdo, SearchDefaults $defaults)
    {
        // ruleid: php-tainted-sql-injection
        $pdo->query("SELECT * FROM item WHERE label LIKE '%" . $payload->term . "%'");
        // ok: php-tainted-sql-injection
        $pdo->query("SELECT * FROM item ORDER BY " . $defaults->column);
    }
}

function sql_shortcode_listing($atts)
{
    global $wpdb;
    $atts = shortcode_atts(['category' => '', 'limit' => 10], $atts);
    // ruleid: php-tainted-sql-injection
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}listing WHERE category = '" . $atts['category'] . "'");
    // ok: php-tainted-sql-injection
    $safe = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}listing WHERE category = %s", $atts['category']));
    return $rows;
}

// A Yii or CakePHP component is configured by the application, not by the
// browser: only a Livewire component's properties and actions are input.
class SqlYiiFormatter extends Component
{
    public $table = 'formats';

    public function asLabel($value)
    {
        // ok: php-tainted-sql-injection
        return $this->db->query("SELECT label FROM " . $this->table . " WHERE code = '" . $value . "'");
    }
}

use Livewire\Component;

class SqlOrdersTable extends Component
{
    public $search = '';
    public int $perPage = 10;
    protected $connection;

    public function render()
    {
        // ruleid: php-tainted-sql-injection
        $rows = $this->db->query("SELECT * FROM orders WHERE ref LIKE '%" . $this->search . "%'");
        // ok: php-tainted-sql-injection
        $page = $this->db->query("SELECT * FROM orders LIMIT " . $this->perPage);
        // ok: php-tainted-sql-injection
        $other = $this->db->query("SELECT * FROM " . $this->connection);
        return view('orders', compact('rows', 'page', 'other'));
    }

    public function sortBy($column)
    {
        // ruleid: php-tainted-sql-injection
        return $this->db->query("SELECT * FROM orders ORDER BY " . $column);
    }

    public function page(int $page)
    {
        // ok: php-tainted-sql-injection
        return $this->db->query("SELECT * FROM orders LIMIT 10 OFFSET " . $page);
    }
}

// ADOdb: Execute() and GetOne() on the connection; a statement's execute()
// receives the bound values.
function sql_adodb_lookup($db, $pdo)
{
    $table = $_GET['table'];
    // ruleid: php-tainted-sql-injection
    $rs = $db->Execute("PRAGMA table_info('$table')");
    // ruleid: php-tainted-sql-injection
    $one = $db->GetOne("SELECT COUNT(*) FROM " . $table);
    // ok: php-tainted-sql-injection
    $rs = $db->Execute("PRAGMA table_info(?)", [$table]);
    $stmt = $pdo->prepare("SELECT * FROM t WHERE name = ?");
    // ok: php-tainted-sql-injection
    $stmt->execute([$_GET['name']]);
}

// A value pushed onto an array is an element of the array.
function sql_array_push($pdo)
{
    $conditions = ['deleted = 0'];
    array_push($conditions, "name = '" . $_GET['name'] . "'");
    // ruleid: php-tainted-sql-injection
    $pdo->query("SELECT * FROM t WHERE " . implode(' AND ', $conditions));
    $fixed = ['deleted = 0'];
    array_push($fixed, 'active = 1');
    // ok: php-tainted-sql-injection
    $pdo->query("SELECT * FROM t WHERE " . implode(' AND ', $fixed));
}

// Symfony: an argument mapped from the query string.
class SqlMappedQueryParameters
{
    public function search(#[MapQueryParameter] string $term, #[MapQueryParameter] int $page, \PDO $pdo)
    {
        // ruleid: php-tainted-sql-injection
        $pdo->query("SELECT * FROM item WHERE label = '" . $term . "'");
        // ok: php-tainted-sql-injection
        $pdo->query("SELECT * FROM item LIMIT 20 OFFSET " . $page);
    }
}

// A static method named query() on an application class is not a connection.
class SqlUserLookup
{
    public function login(\PDO $pdo)
    {
        $username = $_POST['user'];
        // ok: php-tainted-sql-injection
        $user = rcube_user::query($username, 'localhost');
        // ruleid: php-tainted-sql-injection
        $rows = $pdo->query("SELECT * FROM users WHERE name = '" . $username . "'");
    }
}

// PHPCR JCR-SQL2 queries and Pimcore listing conditions.
class SqlContentQueries
{
    public function pages(\PHPCR\SessionInterface $session)
    {
        $category = $_GET['category'];
        $qm = $session->getWorkspace()->getQueryManager();
        // ruleid: php-tainted-sql-injection
        $qm->createQuery("SELECT * FROM [nt:unstructured] AS page WHERE page.[categories] = " . $category, 'JCR-SQL2');
        // ok: php-tainted-sql-injection
        $qm->createQuery("SELECT * FROM [nt:unstructured] AS page WHERE page.[categories] = " . (int) $category, 'JCR-SQL2');
    }

    public function translations(Request $request)
    {
        $field = $request->get('field');
        $list = new \Pimcore\Model\Translation\Listing();
        // ruleid: php-tainted-sql-injection
        $list->setCondition($field . ' LIKE ?', ['%' . $request->get('q') . '%']);
        // ok: php-tainted-sql-injection
        $list->setCondition('`key` LIKE ?', ['%' . $request->get('q') . '%']);
    }
}

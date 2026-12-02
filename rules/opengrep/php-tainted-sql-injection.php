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
    // todoruleid: php-tainted-sql-injection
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

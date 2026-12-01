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

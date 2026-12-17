<?php
// Annotated test file for php-symfony-doctrine-sql-injection. Deliberately vulnerable: do not run.

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\QueryBuilder;
use Symfony\Component\HttpFoundation\Request;

class ProductRepository
{
    public function search(Request $request, Connection $conn)
    {
        $term = $request->query->get('q');
        // ruleid: php-symfony-doctrine-sql-injection
        return $conn->fetchAllAssociative("SELECT * FROM product WHERE name LIKE '%$term%'");
    }

    public function remove(Request $request, Connection $conn)
    {
        // ruleid: php-symfony-doctrine-sql-injection
        $conn->executeStatement('DELETE FROM product WHERE id = ' . $request->request->get('id'));
    }

    public function dql(Request $request, EntityManagerInterface $em)
    {
        $status = $request->query->get('status');
        // ruleid: php-symfony-doctrine-sql-injection
        return $em->createQuery("SELECT p FROM App\Entity\Product p WHERE p.status = '" . $status . "'")->getResult();
    }

    public function sorted(Request $request)
    {
        $qb = $this->createQueryBuilder('p');
        // ruleid: php-symfony-doctrine-sql-injection
        $qb->orderBy('p.' . $request->query->get('sort'), $request->query->get('dir'));
        // ruleid: php-symfony-doctrine-sql-injection
        $qb->andWhere("p.name = '" . $request->query->get('name') . "'");
        return $qb->getQuery()->getResult();
    }

    public function filter(QueryBuilder $qb, Request $request)
    {
        $color = $request->query->get('color');
        // ruleid: php-symfony-doctrine-sql-injection
        $qb->andWhere($qb->expr()->eq('p.color', "'" . $color . "'"));
        // ok: php-symfony-doctrine-sql-injection
        $qb->andWhere($qb->expr()->eq('p.color', ':color'))->setParameter('color', $color);
        return $qb;
    }

    public function safe(Request $request, Connection $conn, EntityManagerInterface $em)
    {
        // ok: php-symfony-doctrine-sql-injection
        $rows = $conn->fetchAllAssociative('SELECT * FROM product WHERE name = ?', [$request->query->get('q')]);
        // ok: php-symfony-doctrine-sql-injection
        $more = $conn->executeQuery('SELECT * FROM product WHERE id = :id', ['id' => $request->query->get('id')]);
        // ok: php-symfony-doctrine-sql-injection
        $q = $em->createQuery('SELECT p FROM App\Entity\Product p WHERE p.status = :s')->setParameter('s', $request->query->get('status'));
        $qb = $this->createQueryBuilder('p');
        // ok: php-symfony-doctrine-sql-injection
        $qb->where('p.slug = :slug')->setParameter('slug', $request->attributes->get('slug'));
        // ok: php-symfony-doctrine-sql-injection
        $qb->andWhere('p.id = ' . (int) $request->query->get('id'));
        $sortable = ['name' => 'p.name', 'price' => 'p.price'];
        $sort = $request->query->get('sort', 'name');
        // ok: php-symfony-doctrine-sql-injection
        $qb->orderBy($sortable[$sort] ?? 'p.name', $request->query->get('dir') === 'asc' ? 'ASC' : 'DESC');
        // ok: php-symfony-doctrine-sql-injection
        $qb->andWhere('p.name = ' . $qb->expr()->literal($request->query->get('name')));
        return [$rows, $more, $q, $qb];
    }

    public function laravelLookalike(\Illuminate\Http\Request $request)
    {
        // ok: php-symfony-doctrine-sql-injection
        return Post::query()->orderBy($request->input('sort'))->get();
    }
}

// ---- Adversarial cases ----
class Adv5SymfonyController extends AbstractController
{
  function adv5_dq1(Request $request, Connection $conn) {
    // ruleid: php-symfony-doctrine-sql-injection
    return $conn->fetchAllAssociative("SELECT * FROM u WHERE n = '" . $request->query->get('n') . "'"); }
  function adv5_dq2(Request $request, Connection $conn) {
    // ok: php-symfony-doctrine-sql-injection
    return $conn->fetchAllAssociative('SELECT * FROM u WHERE n = :n', ['n' => $request->query->get('n')]); }
  function adv5_dq3(Request $request, EntityManagerInterface $em) {
    // ruleid: php-symfony-doctrine-sql-injection
    return $em->createQuery("SELECT u FROM App\\Entity\\User u WHERE u.name = '" . $request->get('name') . "'")->getResult(); }
  function adv5_dq4(Request $request, EntityManagerInterface $em) {
    // ok: php-symfony-doctrine-sql-injection
    return $em->createQuery('SELECT u FROM App\\Entity\\User u WHERE u.name = :n')->setParameter('n', $request->get('name'))->getResult(); }
  function adv5_dq5(Request $request, QueryBuilder $qb) {
    // ruleid: php-symfony-doctrine-sql-injection
    $qb->andWhere('u.status = ' . $request->query->get('status')); }
  function adv5_dq6(Request $request, QueryBuilder $qb) {
    // ok: php-symfony-doctrine-sql-injection
    $qb->andWhere('u.status = :s')->setParameter('s', $request->query->get('status')); }
  function adv5_dq7(Request $request, QueryBuilder $qb) {
    $sort = in_array($request->query->get('sort'), ['name', 'date'], true) ? $request->query->get('sort') : 'id';
    // ok: php-symfony-doctrine-sql-injection
    $qb->orderBy('u.' . $sort); }
  function adv5_dq8(Request $request, QueryBuilder $qb) {
    // ruleid: php-symfony-doctrine-sql-injection
    $qb->orderBy('u.' . $request->query->get('sort'), 'ASC'); }
}

// ---- Native queries and interpolated strings ----
class ReportController extends AbstractController
{
  function nativeConcat(Request $request, EntityManagerInterface $em, $rsm) {
    // ruleid: php-symfony-doctrine-sql-injection
    return $em->createNativeQuery('SELECT * FROM report WHERE owner = ' . $request->query->get('owner'), $rsm)->getResult(); }
  function nativeBound(Request $request, EntityManagerInterface $em, $rsm) {
    // ok: php-symfony-doctrine-sql-injection
    return $em->createNativeQuery('SELECT * FROM report WHERE owner = ?', $rsm)->setParameter(1, $request->query->get('owner'))->getResult(); }
  function interpolated(Request $request, Connection $conn) {
    $kind = $request->query->get('kind');
    // ruleid: php-symfony-doctrine-sql-injection
    return $conn->executeQuery("SELECT * FROM report WHERE kind = '$kind'"); }
  function interpolatedBraces(Request $request, Connection $conn) {
    $kind = $request->request->get('kind');
    // ruleid: php-symfony-doctrine-sql-injection
    return $conn->executeStatement("DELETE FROM report WHERE kind = '{$kind}'"); }
  function interpolatedNumber(Request $request, Connection $conn) {
    $id = (int) $request->query->get('id');
    // ok: php-symfony-doctrine-sql-injection
    return $conn->executeQuery("SELECT * FROM report WHERE id = $id"); }
  function builderInterpolated(Request $request, EntityManagerInterface $em) {
    $v = $request->query->get('v');
    $qb = $em->createQueryBuilder();
    // ruleid: php-symfony-doctrine-sql-injection
    $qb->select('r')->from('App\\Entity\\Report', 'r')->where("r.owner = $v");
    return $qb->getQuery()->getResult(); }
  function builderBound(Request $request, EntityManagerInterface $em) {
    $qb = $em->createQueryBuilder();
    // ok: php-symfony-doctrine-sql-injection
    $qb->select('r')->from('App\\Entity\\Report', 'r')->where('r.owner = :v')->setParameter('v', $request->query->get('v'));
    return $qb->getQuery()->getResult(); }
}

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait SymfonyDoctrineSqlInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }
}

class SymfonyDoctrineSqlInjectionFlowController
{
    use SymfonyDoctrineSqlInjectionFlowTrait;

    private SymfonyDoctrineSqlInjectionFlowService $service;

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
        // ruleid: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        SymfonyDoctrineSqlInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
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

class SymfonyDoctrineSqlInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }

    public function runChecked($v)
    {
        // ok: php-symfony-doctrine-sql-injection
        $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
    }
}

function symfony_doctrine_sql_injection_flow_function($v)
{
    // ruleid: php-symfony-doctrine-sql-injection
    $this->conn->executeStatement('DELETE FROM product WHERE name = ' . $v);
}

symfony_doctrine_sql_injection_flow_function($_POST['value']);

// Symfony form: the query object is filled from the submitted form.
class DoctrineFormSearchController extends AbstractController
{
    public function searchByForm(Request $request, Connection $conn)
    {
        $query = new ReportQuery();
        $form = $this->createForm(ReportSearchType::class, $query);
        $form->handleRequest($request);
        // ruleid: php-symfony-doctrine-sql-injection
        $conn->executeQuery("SELECT * FROM report WHERE title LIKE '%" . $query->getTerm() . "%'");
        // ok: php-symfony-doctrine-sql-injection
        $conn->executeQuery("SELECT * FROM report WHERE title LIKE ?", ['%' . $query->getTerm() . '%']);
    }

    public function searchDefaults(Connection $conn)
    {
        $query = new ReportQuery();
        // ok: php-symfony-doctrine-sql-injection
        $conn->executeQuery("SELECT * FROM report ORDER BY " . $query->getDefaultOrder());
    }
}

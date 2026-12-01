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

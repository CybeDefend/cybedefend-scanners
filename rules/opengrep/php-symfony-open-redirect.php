<?php
// Annotated test file for php-symfony-open-redirect. Deliberately vulnerable: do not run.

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;

class LoginController extends AbstractController
{
    public function afterLogin(Request $request)
    {
        $target = $request->query->get('_target_path');
        // ruleid: php-symfony-open-redirect
        return $this->redirect($target);
    }

    public function back(Request $request)
    {
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($request->headers->get('referer'));
    }

    public function form(Request $request)
    {
        $url = $request->request->get('return_url') ?? '/';
        // ruleid: php-symfony-open-redirect
        return $this->redirect($url . '?saved=1');
    }

    public function routes(Request $request)
    {
        // ok: php-symfony-open-redirect
        return $this->redirectToRoute('app_product_show', ['id' => $request->query->get('id')]);
    }

    public function generated(Request $request)
    {
        // ok: php-symfony-open-redirect
        return $this->redirect($this->generateUrl($request->attributes->get('_route'), ['page' => $request->query->get('page')]));
    }

    public function generated2(Request $request)
    {
        $url = $this->generateUrl('app_search', ['q' => $request->query->get('q')]);
        // ok: php-symfony-open-redirect
        return new RedirectResponse($url);
    }

    public function router(Request $request, $router)
    {
        // ok: php-symfony-open-redirect
        return new RedirectResponse($router->generate('app_home', ['ref' => $request->headers->get('referer')]));
    }

    public function allowlisted(Request $request)
    {
        $target = $request->query->get('next');
        if (!in_array($target, ['/account', '/orders'], true)) {
            $target = '/account';
        }
        // ok: php-symfony-open-redirect
        return $this->redirect($target);
    }

    public function canonical(Request $request)
    {
        $iri = $this->iriConverter->getIriFromResource($this->product);
        $query = $request->getQueryString();
        if (null !== $query) {
            $iri .= sprintf('?%s', $query);
        }
        // ok: php-symfony-open-redirect
        return new RedirectResponse($iri, 301);
    }

    public function constant()
    {
        // ok: php-symfony-open-redirect
        return $this->redirect('https://example.com/docs');
    }
}

// Yii 2 controller: an array is a route of the application, a string is a URL.
class YiiGroupController
{
    public function actionEdit()
    {
        $group = Group::findOne(['id' => Yii::$app->request->get('id')]);
        // ok: php-symfony-open-redirect
        return $this->redirect(['/admin/group/edit', 'id' => Yii::$app->request->get('id')]);
    }

    public function actionBack()
    {
        // ruleid: php-symfony-open-redirect
        return $this->redirect(Yii::$app->request->get('returnUrl'));
    }
}

// ---- Adversarial cases ----
class Adv5SymfonyController extends AbstractController
{
  function adv5_sr1(Request $request) {
    // ruleid: php-symfony-open-redirect
    return $this->redirect($request->query->get('next')); }
  function adv5_sr2(Request $request) {
    // ok: php-symfony-open-redirect
    return $this->redirectToRoute('home', ['q' => $request->query->get('q')]); }
  function adv5_sr3(Request $request) {
    // ruleid: php-symfony-open-redirect
    return new RedirectResponse($request->headers->get('referer')); }
  function adv5_sr4(Request $request) {
    // ok: php-symfony-open-redirect
    return new RedirectResponse($this->generateUrl('profile', ['id' => $request->query->get('id')])); }
  function adv5_sr5(Request $request) {
    // ok: php-symfony-open-redirect
    return $this->redirect('/account?tab=' . urlencode($request->query->get('tab'))); }
}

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

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait SymfonyOpenRedirectFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($v);
    }
}

class SymfonyOpenRedirectFlowController
{
    use SymfonyOpenRedirectFlowTrait;

    private SymfonyOpenRedirectFlowService $service;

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
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-symfony-open-redirect
        return new RedirectResponse($v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-symfony-open-redirect
        return new RedirectResponse($v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        SymfonyOpenRedirectFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($v);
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

class SymfonyOpenRedirectFlowService
{
    public function run($v)
    {
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse($v);
    }

    public function runChecked($v)
    {
        // ok: php-symfony-open-redirect
        return new RedirectResponse($v);
    }
}

function symfony_open_redirect_flow_function($v)
{
    // ruleid: php-symfony-open-redirect
    return new RedirectResponse($v);
}

symfony_open_redirect_flow_function($_POST['value']);

// A redirect to a local path that the code writes itself stays on the site.
class OpenRedirectLocalPathSymfonyController extends AbstractController
{
    public function reset(Request $request)
    {
        $token = $request->query->get('token');
        if ($token === '') {
            // ok: php-symfony-open-redirect
            return $this->redirect("/reset/{$token}");
        }
        // ok: php-symfony-open-redirect
        return new RedirectResponse('/reset/' . $token);
    }
}

// Redirecting to the path of the request: "//host/path" names another host.
class RedirectTrailingSlashController extends AbstractController
{
    public function removeTrailingSlash(Request $request)
    {
        // ruleid: php-symfony-open-redirect
        return new RedirectResponse(rtrim($request->getRequestUri(), ' '));
    }

    public function removeTrailingSlashSafe(Request $request)
    {
        // ok: php-symfony-open-redirect
        return new RedirectResponse('/' . ltrim($request->getRequestUri(), '/'));
    }
}

// Silverstripe: the return URL of dev/build, checked to be on this site or not.
class DatabaseAdmin extends Controller
{
    public function build()
    {
        if (isset($_GET['returnURL'])) {
            // ruleid: php-symfony-open-redirect
            $this->redirect($_GET['returnURL']);
        }
    }

    public function buildChecked()
    {
        $url = $this->getReturnURL();
        if ($url) {
            // ok: php-symfony-open-redirect
            $this->redirect($url);
        }
    }

    protected function getReturnURL()
    {
        $url = $this->request->getVar('returnURL');
        if (empty($url) || !Director::is_site_url($url)) {
            return null;
        }
        return Director::absoluteURL($url, true);
    }
}

<?php
// Annotated test file for php-tainted-template-injection. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;

class PreviewController
{
    public function twigPreview(\Symfony\Component\HttpFoundation\Request $request, \Twig\Environment $twig)
    {
        $source = $request->request->get('template');
        // ruleid: php-tainted-template-injection
        $template = $twig->createTemplate($source);
        // ruleid: php-tainted-template-injection
        $other = $twig->createTemplate('Hello ' . $request->query->get('name'));
        return $template->render([]) . $other->render([]);
    }

    public function bladePreview(Request $request)
    {
        // ruleid: php-tainted-template-injection
        return Blade::render($request->input('body'), ['user' => $request->user()]);
    }

    public function smarty($smarty)
    {
        // ruleid: php-tainted-template-injection
        return $smarty->fetch('string:' . $_POST['tpl']);
    }

    public function safeTwig(\Symfony\Component\HttpFoundation\Request $request, \Twig\Environment $twig)
    {
        // ok: php-tainted-template-injection
        return $twig->render('preview.html.twig', ['body' => $request->request->get('template')]);
    }

    public function safeBlade(Request $request)
    {
        // ok: php-tainted-template-injection
        return Blade::render('Hello, {{ $name }}', ['name' => $request->input('name')]);
    }

    public function safeSmarty($smarty)
    {
        $smarty->assign('name', $_GET['name']);
        // ok: php-tainted-template-injection
        return $smarty->fetch('page.tpl');
    }

    public function fromDatabase(\Twig\Environment $twig, $page)
    {
        // ok: php-tainted-template-injection
        return $twig->createTemplate($page->getBody())->render([]);
    }
}

// Drupal inline_template render element.
function drupal_preview(array &$form, $form_state)
{
    $form['preview'] = [
        '#type' => 'inline_template',
        // ruleid: php-tainted-template-injection
        '#template' => $form_state->getValue('template'),
    ];
    $form['greeting'] = [
        '#type' => 'inline_template',
        // ok: php-tainted-template-injection
        '#template' => '<p>Hello {{ name }}</p>',
        '#context' => ['name' => $form_state->getValue('name')],
    ];
    return $form;
}

// ---- Adversarial cases ----
function adv5_t1($twig) {
  // ruleid: php-tainted-template-injection
  echo $twig->createTemplate($_POST['tpl'])->render([]); }
function adv5_t2($twig) {
  // ok: php-tainted-template-injection
  echo $twig->render('page.html.twig', ['name' => $_POST['name']]); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedTemplateInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }
}

class TaintedTemplateInjectionFlowController
{
    use TaintedTemplateInjectionFlowTrait;

    private TaintedTemplateInjectionFlowService $service;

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
        // ruleid: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedTemplateInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-template-injection
        $this->twig->createTemplate($v);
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

class TaintedTemplateInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-template-injection
        $this->twig->createTemplate($v);
    }
}

function tainted_template_injection_flow_function($v)
{
    // ruleid: php-tainted-template-injection
    $this->twig->createTemplate($v);
}

tainted_template_injection_flow_function($_POST['value']);

// Craft CMS: a request value compiled as a Twig template by the view.
class TplRedirectController extends \craft\web\Controller
{
    public function actionSubmit()
    {
        $redirect = Craft::$app->getRequest()->getBodyParam('redirect');
        // ruleid: php-tainted-template-injection
        $url = Craft::$app->getView()->renderObjectTemplate($redirect, $this->submission);
        // ruleid: php-tainted-template-injection
        $title = $this->getView()->renderString($_POST['titleFormat']);
        // ok: php-tainted-template-injection
        $fixed = Craft::$app->getView()->renderObjectTemplate('{title} - {id}', $this->submission);
        // ok: php-tainted-template-injection
        $page = Craft::$app->getView()->renderTemplate('pages/thanks', ['name' => $_POST['name']]);
        return $this->redirect($url);
    }
}

// October CMS / Winter CMS: the Twig facade compiles the string.
function tpl_october_mail_subject()
{
    // ruleid: php-tainted-template-injection
    return Twig::parse(post('subject'), ['name' => 'x']);
}

function tpl_october_mail_subject_fixed()
{
    // ok: php-tainted-template-injection
    return Twig::parse('Hello {{ name }}', ['name' => post('name')]);
}

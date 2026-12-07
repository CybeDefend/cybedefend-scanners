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

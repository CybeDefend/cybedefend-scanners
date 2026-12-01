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

<?php
// Annotated test file for php-tainted-path-traversal. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\BinaryFileResponse;

function download()
{
    $name = $_GET['file'];
    // ruleid: php-tainted-path-traversal
    readfile('/var/app/exports/' . $name);
    // ruleid: php-tainted-path-traversal
    $data = file_get_contents("/var/app/exports/$name");
    // ruleid: php-tainted-path-traversal
    unlink(UPLOAD_DIR . '/' . $_POST['delete']);
    // ruleid: php-tainted-path-traversal
    $fh = fopen($_REQUEST['log'], 'r');
    // ruleid: php-tainted-path-traversal
    file_put_contents('/tmp/' . $_GET['name'], $_POST['body']);
    // Existence checks are not reported: they only leak whether a file exists (and on PHP < 8 a phar:// path).
    // ok: php-tainted-path-traversal
    $exists = file_exists($_GET['avatar']);
    return [$data, $fh];
}

class FileController
{
    public function show(\Symfony\Component\HttpFoundation\Request $request)
    {
        $path = $this->dir . '/' . $request->query->get('path');
        // ruleid: php-tainted-path-traversal
        return new BinaryFileResponse($path);
    }

    public function laravel(Request $request)
    {
        // ruleid: php-tainted-path-traversal
        return response()->download(storage_path('app/reports/' . $request->input('report')));
    }

    public function upload(Request $request)
    {
        $file = $request->file('avatar');
        // ruleid: php-tainted-path-traversal
        $file->move(public_path('avatars'), $request->input('filename'));
        // ok: php-tainted-path-traversal
        $file->move(public_path('avatars'), $file->hashName());
        // ok: php-tainted-path-traversal
        $file->move(public_path('avatars'), $file->getClientOriginalName());
    }

    public function safe(Request $request)
    {
        $name = basename($request->input('report'));
        // ok: php-tainted-path-traversal
        $a = file_get_contents(storage_path('app/reports/' . $name));
        // ok: php-tainted-path-traversal
        $b = readfile('/var/app/exports/' . (int) $_GET['id'] . '.csv');
        // ok: php-tainted-path-traversal
        $body = file_get_contents('php://input');
        $base = realpath('/var/app/exports');
        $full = realpath($base . '/' . $_GET['file']);
        if ($full === false || !str_starts_with($full, $base . '/')) {
            throw new RuntimeException('invalid path');
        }
        // ok: php-tainted-path-traversal
        $c = file_get_contents($full);
        // ok: php-tainted-path-traversal
        move_uploaded_file($_FILES['doc']['tmp_name'], '/var/uploads/' . $_FILES['doc']['name']);
        // ok: php-tainted-path-traversal
        $d = readfile(UPLOAD_DIR . '/' . str_replace('..', '', $_GET['file']));
        $edit = wp_unslash($_REQUEST['file']);
        validate_file_to_edit($edit, $allowed_files);
        // ok: php-tainted-path-traversal
        $e = fopen($edit, 'r');
        return [$a, $b, $body, $c, $d, $e];
    }

    public function notAPath(Request $request, $repo)
    {
        // ok: php-tainted-path-traversal
        $repo->move($request->input('page'), $request->input('target'));
        // ok: php-tainted-path-traversal
        return file_get_contents(config('app.template'));
    }
}

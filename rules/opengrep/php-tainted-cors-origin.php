<?php
// Annotated test file for php-tainted-cors-origin. Deliberately vulnerable: do not run.

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

function api()
{
    // ruleid: php-tainted-cors-origin
    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
    header('Access-Control-Allow-Credentials: true');
}

class CorsListener
{
    public function onResponse(Request $request, Response $response)
    {
        $origin = $request->headers->get('Origin');
        // ruleid: php-tainted-cors-origin
        $response->headers->set('Access-Control-Allow-Origin', $origin);
    }

    public function laravel(\Illuminate\Http\Request $request, $response)
    {
        // ruleid: php-tainted-cors-origin
        return $response->header('Access-Control-Allow-Origin', $request->header('Origin'));
    }

    public function safe(Request $request, Response $response)
    {
        $origin = $request->headers->get('Origin');
        if (in_array($origin, ['https://app.example.com', 'https://admin.example.com'], true)) {
            // ok: php-tainted-cors-origin
            $response->headers->set('Access-Control-Allow-Origin', $origin);
        }
        // ok: php-tainted-cors-origin
        $response->headers->set('Access-Control-Allow-Origin', 'https://app.example.com');
        // ok: php-tainted-cors-origin
        $response->headers->set('X-Origin-Seen', $origin);
        // ok: php-tainted-cors-origin
        header('Access-Control-Allow-Origin: *');
    }
}

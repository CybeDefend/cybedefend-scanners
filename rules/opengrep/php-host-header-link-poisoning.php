<?php
// Annotated test file for php-host-header-link-poisoning. Deliberately vulnerable: do not run.

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Mail;
use Symfony\Component\Mime\Email;

function forgot_password()
{
    $token = bin2hex(random_bytes(32));
    $link = 'https://' . $_SERVER['HTTP_HOST'] . '/reset.php?token=' . $token;
    // ruleid: php-host-header-link-poisoning
    mail($_POST['email'], 'Reset your password', "Click here: $link");
    $mail = new PHPMailer(true);
    // ruleid: php-host-header-link-poisoning
    $mail->Body = '<a href="https://' . $_SERVER['HTTP_X_FORWARDED_HOST'] . '/verify?t=' . $token . '">Verify</a>';
    // ok: php-host-header-link-poisoning
    mail($_POST['email'], 'Reset your password', 'Click here: ' . getenv('APP_URL') . '/reset.php?token=' . $token);
    // ok: php-host-header-link-poisoning
    mail($_POST['email'], 'Welcome', 'Hello ' . $_POST['name']);
    // ok: php-host-header-link-poisoning
    error_log('reset requested on ' . $_SERVER['HTTP_HOST']);
    // ok: php-host-header-link-poisoning
    header('Location: https://' . $_SERVER['HTTP_HOST'] . '/done');
}

class PasswordController
{
    public function sendLink(Request $request)
    {
        $token = Str::random(64);
        $url = $request->getSchemeAndHttpHost() . '/password/reset/' . $token;
        // ruleid: php-host-header-link-poisoning
        Mail::raw("Reset: $url", fn ($m) => $m->to($request->input('email')));
        // ruleid: php-host-header-link-poisoning
        $this->sendPasswordResetEmail($request->input('email'), $url);
        $email = (new Email())->to($request->input('email'))->subject('Invite');
        // ruleid: php-host-header-link-poisoning
        $email->html('<a href="https://' . $request->getHost() . '/join/' . $token . '">Join</a>');
        // ok: php-host-header-link-poisoning
        $email->html('<a href="' . config('app.url') . '/join/' . $token . '">Join</a>');
        $configured = new Uri(config('app.url'));
        // ok: php-host-header-link-poisoning
        $email->html('<a href="https://' . $configured->getHost() . '/join/' . $token . '">Join</a>');
        // ruleid: php-host-header-link-poisoning
        Mail::to($request->input('email'))->send(new VerifyEmail(request()->root() . '/verify/' . $token));
        // ok: php-host-header-link-poisoning
        return response()->json(['host' => $request->getHost()]);
    }
}

// ---- Adversarial cases ----
function adv5_hh1($email) {
  // ruleid: php-host-header-link-poisoning
  $link = 'https://' . $_SERVER['HTTP_HOST'] . '/reset?token=' . $token; mail($email, 'Reset', $link); }
function adv5_hh2($email) {
  // ok: php-host-header-link-poisoning
  $link = config('app.url') . '/reset?token=' . $token; mail($email, 'Reset', $link); }

<?php
// Annotated test file for php-tainted-mail-header-injection. Deliberately vulnerable: do not run.

function contact()
{
    $from = $_POST['email'];
    $headers = "From: $from\r\nReply-To: $from";
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', $_POST['message'], $headers);
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', 'From: ' . $_POST['name'] . ' <noreply@example.com>');
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', ['From' => 'noreply@example.com', 'Reply-To' => $_POST['email']]);
}

function safe()
{
    $from = filter_var($_POST['email'], FILTER_VALIDATE_EMAIL);
    if ($from === false) {
        return;
    }
    // ok: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', 'Reply-To: ' . $from);
    // ok: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', $_POST['message'], 'From: noreply@example.com');
    // ok: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', $_POST['message']);
}

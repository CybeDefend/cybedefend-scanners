<?php
// Annotated test file for php-tainted-mail-additional-parameters. Deliberately vulnerable: do not run.

function send()
{
    $sender = $_POST['from'];
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', '-f' . $sender);
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', "-f{$_GET['bounce']}");
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', [], '-f' . escapeshellarg($_POST['from']));
}

function safe()
{
    // ok: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', $_POST['body'], '', '-fnoreply@example.com');
    // ok: php-tainted-mail-additional-parameters
    mail($_POST['to'], 'Hi', 'Body');
    $sender = $_POST['from'];
    if (!in_array($sender, ['sales@example.com', 'support@example.com'], true)) {
        return;
    }
    // ok: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', '-f' . $sender);
}

// ---- Adversarial cases ----
function adv5_cmd11() {
  // ruleid: php-tainted-mail-additional-parameters
  mail('a@b.c', 's', 'm', '', '-f' . $_POST['from']); }

<?php
// Annotated test file for php-tainted-ldap-injection. Deliberately vulnerable: do not run.

function login($conn)
{
    $user = $_POST['username'];
    $filter = "(&(objectClass=person)(uid=$user))";
    // ruleid: php-tainted-ldap-injection
    $result = ldap_search($conn, 'ou=people,dc=example,dc=com', $filter);
    // ruleid: php-tainted-ldap-injection
    $list = ldap_list($conn, 'dc=example,dc=com', '(cn=' . $_GET['cn'] . ')');
    // ruleid: php-tainted-ldap-injection
    $bind = ldap_bind($conn, 'uid=' . $user . ',ou=people,dc=example,dc=com', $_POST['password']);
    return [$result, $list, $bind];
}

function symfony(\Symfony\Component\HttpFoundation\Request $request, $ldap)
{
    // ruleid: php-tainted-ldap-injection
    return $ldap->query('dc=example,dc=com', '(mail=' . $request->request->get('email') . ')')->execute();
}

function safe($conn, $ldap)
{
    $user = ldap_escape($_POST['username'], '', LDAP_ESCAPE_FILTER);
    // ok: php-tainted-ldap-injection
    $a = ldap_search($conn, 'ou=people,dc=example,dc=com', "(uid=$user)");
    $dn = 'uid=' . ldap_escape($_POST['username'], '', LDAP_ESCAPE_DN) . ',ou=people,dc=example,dc=com';
    // ok: php-tainted-ldap-injection
    $b = ldap_bind($conn, $dn, $_POST['password']);
    // ok: php-tainted-ldap-injection
    $c = $ldap->query('dc=example,dc=com', '(mail=' . $ldap->escape($_POST['email'], '', LDAP_ESCAPE_FILTER) . ')');
    // ok: php-tainted-ldap-injection
    $d = ldap_search($conn, 'dc=example,dc=com', '(objectClass=group)', ['cn', $_GET['attr']]);
    return [$a, $b, $c, $d];
}

// ---- Adversarial cases ----
function adv5_l1($ds) {
  // ruleid: php-tainted-ldap-injection
  ldap_search($ds, 'dc=x', '(uid=' . $_POST['u'] . ')'); }
function adv5_l2($ds) {
  // ok: php-tainted-ldap-injection
  ldap_search($ds, 'dc=x', '(uid=' . ldap_escape($_POST['u'], '', LDAP_ESCAPE_FILTER) . ')'); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedLdapInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }
}

class TaintedLdapInjectionFlowController
{
    use TaintedLdapInjectionFlowTrait;

    private TaintedLdapInjectionFlowService $service;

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
        // ruleid: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedLdapInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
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

class TaintedLdapInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }

    public function runChecked($v)
    {
        // ok: php-tainted-ldap-injection
        ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
    }
}

function tainted_ldap_injection_flow_function($v)
{
    // ruleid: php-tainted-ldap-injection
    ldap_list($this->conn, 'dc=example,dc=com', '(cn=' . $v . ')');
}

tainted_ldap_injection_flow_function($_POST['value']);

// Annotated test file for java-ldap-returning-objects. Deliberately vulnerable: do not run.
package com.example.ldap;

import javax.naming.directory.SearchControls;

public class Searches {
    public SearchControls objects() {
        // ruleid: java-ldap-returning-objects
        return new SearchControls(SearchControls.SUBTREE_SCOPE, 0, 0, null, true, false);
    }

    public SearchControls setter() {
        SearchControls sc = new SearchControls();
        // ruleid: java-ldap-returning-objects
        sc.setReturningObjFlag(true);
        return sc;
    }

    public SearchControls attributesOnly() {
        // ok: java-ldap-returning-objects
        return new SearchControls(SearchControls.SUBTREE_SCOPE, 0, 0, new String[] {"cn", "mail"}, false, false);
    }

    public SearchControls defaults() {
        SearchControls sc = new SearchControls();
        // ok: java-ldap-returning-objects
        sc.setReturningObjFlag(false);
        return sc;
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_ldap_returning_objects {

    void controls() {
        javax.naming.directory.SearchControls sc = new javax.naming.directory.SearchControls();
        // ruleid: java-ldap-returning-objects
        sc.setReturningObjFlag(true);
        javax.naming.directory.SearchControls safe = new javax.naming.directory.SearchControls();
        // ok: java-ldap-returning-objects
        safe.setReturningObjFlag(false);
    }
}

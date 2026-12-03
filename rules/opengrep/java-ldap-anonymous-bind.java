// Annotated test file for java-ldap-anonymous-bind. Deliberately vulnerable: do not run.
package com.example.ldap;

import java.util.Hashtable;
import javax.naming.Context;
import javax.naming.directory.InitialDirContext;

public class Bind {
    public InitialDirContext anonymous(String url) throws Exception {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, url);
        // ruleid: java-ldap-anonymous-bind
        env.put(Context.SECURITY_AUTHENTICATION, "none");
        return new InitialDirContext(env);
    }

    public void literalKey(Hashtable<String, String> env) {
        // ruleid: java-ldap-anonymous-bind
        env.put("java.naming.security.authentication", "none");
    }

    public InitialDirContext simple(String url, String dn, String pw) throws Exception {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.PROVIDER_URL, url);
        // ok: java-ldap-anonymous-bind
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        env.put(Context.SECURITY_PRINCIPAL, dn);
        env.put(Context.SECURITY_CREDENTIALS, pw);
        return new InitialDirContext(env);
    }

    public void unrelated(java.util.Map<String, String> settings) {
        // ok: java-ldap-anonymous-bind
        settings.put("compression", "none");
    }
}

// Fully qualified names.
class FullyQualified_java_ldap_anonymous_bind {
    void environment() {
        java.util.Hashtable<String, Object> env = new java.util.Hashtable<>();
        // ruleid: java-ldap-anonymous-bind
        env.put(javax.naming.Context.SECURITY_AUTHENTICATION, "none");
        java.util.Hashtable<String, Object> bound = new java.util.Hashtable<>();
        // ok: java-ldap-anonymous-bind
        bound.put(javax.naming.Context.SECURITY_AUTHENTICATION, "simple");
    }
}

// Annotated test file for kotlin-ldap-anonymous-bind. Deliberately vulnerable: do not run.
package com.example.ldap

import java.util.Hashtable
import javax.naming.Context
import javax.naming.directory.InitialDirContext

fun anonymous(url: String): InitialDirContext {
    val env = Hashtable<String, String>()
    env[Context.PROVIDER_URL] = url
    // ruleid: kotlin-ldap-anonymous-bind
    env[Context.SECURITY_AUTHENTICATION] = "none"
    return InitialDirContext(env)
}

fun pairs(url: String) = hashMapOf(
    Context.PROVIDER_URL to url,
    // ruleid: kotlin-ldap-anonymous-bind
    Context.SECURITY_AUTHENTICATION to "none",
)

fun simple(url: String, dn: String, pw: String): InitialDirContext {
    val env = Hashtable<String, String>()
    // ok: kotlin-ldap-anonymous-bind
    env[Context.SECURITY_AUTHENTICATION] = "simple"
    env[Context.SECURITY_PRINCIPAL] = dn
    env[Context.SECURITY_CREDENTIALS] = pw
    return InitialDirContext(env)
}

fun unrelated(settings: MutableMap<String, String>) {
    // ok: kotlin-ldap-anonymous-bind
    settings["compression"] = "none"
}

// --- Adversarial cases ---
object Round5LdapEnv {
    fun simpleBind(env: Hashtable<String, Any>, password: String) {
        // ok: kotlin-ldap-anonymous-bind
        env[Context.SECURITY_AUTHENTICATION] = "simple"
        env[Context.SECURITY_CREDENTIALS] = password
    }

    fun mapLiteral(): Map<String, String> =
        // ruleid: kotlin-ldap-anonymous-bind
        mapOf(Context.SECURITY_AUTHENTICATION to "none")
}

// Annotated test file for kotlin-ldap-returning-objects. Deliberately vulnerable: do not run.
package com.example.ldap

import javax.naming.directory.SearchControls

class Searches {
    // ruleid: kotlin-ldap-returning-objects
    fun objects(): SearchControls = SearchControls(SearchControls.SUBTREE_SCOPE, 0, 0, null, true, false)

    fun setter(): SearchControls {
        val sc = SearchControls()
        // ruleid: kotlin-ldap-returning-objects
        sc.setReturningObjFlag(true)
        return sc
    }

    fun property(): SearchControls {
        val sc = SearchControls()
        sc.searchScope = SearchControls.SUBTREE_SCOPE
        // ruleid: kotlin-ldap-returning-objects
        sc.returningObjFlag = true
        return sc
    }

    fun applied(): SearchControls = SearchControls().apply {
        searchScope = SearchControls.SUBTREE_SCOPE
        // ruleid: kotlin-ldap-returning-objects
        returningObjFlag = true
    }

    // --- negatives ---

    // ok: kotlin-ldap-returning-objects
    fun attributesOnly(): SearchControls = SearchControls(SearchControls.SUBTREE_SCOPE, 0, 0, arrayOf("cn", "mail"), false, false)

    fun defaults(): SearchControls {
        val sc = SearchControls()
        // ok: kotlin-ldap-returning-objects
        sc.setReturningObjFlag(false)
        return sc
    }

    fun appliedOff(): SearchControls = SearchControls().apply {
        // ok: kotlin-ldap-returning-objects
        returningObjFlag = false
    }

    fun unrelated(settings: Settings) {
        // ok: kotlin-ldap-returning-objects
        settings.enabled = true
    }
}

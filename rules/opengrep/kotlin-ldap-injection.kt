// Annotated test file for kotlin-ldap-injection. Deliberately vulnerable: do not run.
package com.example.ldap

import com.unboundid.ldap.sdk.Filter
import com.unboundid.ldap.sdk.LDAPConnection
import com.unboundid.ldap.sdk.SearchScope
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import jakarta.servlet.http.HttpServletRequest
import jakarta.ws.rs.GET
import jakarta.ws.rs.Path
import jakarta.ws.rs.QueryParam
import javax.naming.directory.DirContext
import javax.naming.directory.SearchControls
import org.springframework.ldap.core.LdapTemplate
import org.springframework.ldap.filter.EqualsFilter
import org.springframework.ldap.query.LdapQueryBuilder
import org.springframework.ldap.support.LdapEncoder
import org.springframework.web.bind.annotation.*

data class LoginForm(val user: String, val password: String)

@RestController
class DirectoryController(private val ldapTemplate: LdapTemplate, private val ctx: DirContext) {

    @GetMapping("/people")
    fun people(@RequestParam uid: String): Any {
        // ruleid: kotlin-ldap-injection
        return ctx.search("ou=people,dc=example,dc=com", "(uid=$uid)", SearchControls())
    }

    @PostMapping("/login")
    fun login(@RequestBody form: LoginForm): Boolean {
        val filter = "(&(objectClass=person)(uid=" + form.user + "))"
        // ruleid: kotlin-ldap-injection
        return ldapTemplate.authenticate("", filter, form.password)
    }

    @GetMapping("/mail")
    fun mail(@RequestHeader("X-Mail") mail: String): Any {
        val f = buildString {
            append("(mail=")
            append(mail)
            append(")")
        }
        // ruleid: kotlin-ldap-injection
        return ldapTemplate.search("", f) { attrs: Any -> attrs }
    }

    @GetMapping("/query")
    fun query(@RequestParam cn: String): Any {
        // ruleid: kotlin-ldap-injection
        val q = LdapQueryBuilder.query().filter("(cn=$cn)")
        return ldapTemplate.search(q) { a: Any -> a }
    }

    // --- negatives ---

    @GetMapping("/people/ok")
    fun peopleParam(@RequestParam uid: String): Any {
        // ok: kotlin-ldap-injection
        return ctx.search("ou=people,dc=example,dc=com", "(uid={0})", arrayOf<Any>(uid), SearchControls())
    }

    @GetMapping("/people/encoded")
    fun peopleEncoded(@RequestParam uid: String): Any {
        val safe = LdapEncoder.filterEncode(uid)
        // ok: kotlin-ldap-injection
        return ctx.search("ou=people,dc=example,dc=com", "(uid=$safe)", SearchControls())
    }

    @GetMapping("/people/filter")
    fun peopleFilter(@RequestParam uid: String): Any {
        val filter = EqualsFilter("uid", uid).encode()
        // ok: kotlin-ldap-injection
        return ldapTemplate.search("", filter) { a: Any -> a }
    }

    @GetMapping("/people/builder")
    fun builder(@RequestParam uid: String): Any {
        // ok: kotlin-ldap-injection
        return ldapTemplate.search(LdapQueryBuilder.query().where("uid").`is`(uid)) { a: Any -> a }
    }

    @GetMapping("/people/id")
    fun byNumber(@RequestParam id: Int): Any {
        // ok: kotlin-ldap-injection
        return ctx.search("ou=people", "(employeeNumber=$id)", SearchControls())
    }

    fun internal(group: String): Any {
        // ok: kotlin-ldap-injection
        return ctx.search("ou=groups", "(cn=$group)", SearchControls())
    }

    @GetMapping("/search")
    fun productSearch(@RequestParam q: String, repo: ProductRepository): Any {
        // ok: kotlin-ldap-injection
        return repo.search(q, 10)
    }
}

fun servlet(request: HttpServletRequest, conn: LDAPConnection) {
    val user = request.getParameter("user")
    // ruleid: kotlin-ldap-injection
    conn.search("dc=example,dc=com", SearchScope.SUB, "(uid=$user)")
    // ok: kotlin-ldap-injection
    conn.search("dc=example,dc=com", SearchScope.SUB, Filter.createEqualityFilter("uid", user))
    // ruleid: kotlin-ldap-injection
    val f = Filter.create("(uid=$user)")
    // ok: kotlin-ldap-injection
    val g = Filter.create("(uid=${Filter.encodeValue(user)})")
}

fun Application.ldapRoutes(ldapTemplate: LdapTemplate) {
    routing {
        get("/ktor/user/{name}") {
            val name = call.parameters["name"]
            // ruleid: kotlin-ldap-injection
            ldapTemplate.search("ou=people", "(cn=$name)") { a: Any -> a }
        }
    }
}

@Path("/dir")
class JaxRsDirectory(private val dirContext: DirContext) {
    @GET
    fun find(@QueryParam("uid") uid: String): Any {
        // ruleid: kotlin-ldap-injection
        return dirContext.search("ou=people", "(uid=" + uid + ")", SearchControls())
    }
}

interface ProductRepository { fun search(q: String, limit: Int): List<String> }

// --- Adversarial cases ---

@RestController
class Round5Directory(private val ldapTemplate: LdapTemplate, private val ctx: DirContext) {
    @GetMapping("/r5/and")
    fun andFilter(@RequestParam uid: String, @RequestParam dept: String): Any {
        val filter = "(&(uid=$uid)(ou=$dept))"
        // ruleid: kotlin-ldap-injection
        return ctx.search("ou=people,dc=example,dc=org", filter, SearchControls())
    }

    @GetMapping("/r5/format")
    fun formatted(@RequestParam mail: String): Any {
        val filter = String.format("(mail=%s)", mail)
        // ruleid: kotlin-ldap-injection
        return ldapTemplate.search("", filter, mapper)
    }

    @GetMapping("/r5/ok-esapi")
    fun esapiEncoded(@RequestParam uid: String): Any {
        val filter = "(uid=" + encoder.encodeForLDAP(uid) + ")"
        // ok: kotlin-ldap-injection
        return ctx.search("ou=people,dc=example,dc=org", filter, SearchControls())
    }

    @GetMapping("/r5/ok-spring")
    fun springEncoded(@RequestParam uid: String): Any {
        val filter = "(uid=${LdapEncoder.filterEncode(uid)})"
        // ok: kotlin-ldap-injection
        return ldapTemplate.search("", filter, mapper)
    }

    @GetMapping("/r5/ok-builder")
    fun queryBuilder(@RequestParam uid: String): Any =
        // ok: kotlin-ldap-injection
        ldapTemplate.search(LdapQueryBuilder.query().where("uid").`is`(uid), mapper)

    @GetMapping("/r5/ok-args")
    fun filterArguments(@RequestParam uid: String): Any =
        // ok: kotlin-ldap-injection
        ctx.search("ou=people,dc=example,dc=org", "(uid={0})", arrayOf(uid), SearchControls())

    @GetMapping("/r5/ok-lookalike")
    fun unrelatedSearch(@RequestParam q: String, productIndex: ProductIndex): Any =
        // ok: kotlin-ldap-injection
        productIndex.search("products", q)
}

// Bind DN built from the login name (shape seen in a real advisory).
fun round5Bind(credential: UserPasswordCredential, userDNFormat: String, env: MutableMap<String, Any?>) {
    env[Context.SECURITY_AUTHENTICATION] = "simple"
    // ruleid: kotlin-ldap-injection
    env[Context.SECURITY_PRINCIPAL] = userDNFormat.format(credential.name)
    env[Context.SECURITY_CREDENTIALS] = credential.password
}

fun round5BindEscaped(credential: UserPasswordCredential, userDNFormat: String, env: MutableMap<String, Any?>) {
    // ok: kotlin-ldap-injection
    env[Context.SECURITY_PRINCIPAL] = userDNFormat.format(ldapEscape(credential.name))
}

fun round5BindServiceAccount(config: LdapConfig, env: Hashtable<String, Any?>) {
    // ok: kotlin-ldap-injection
    env.put(Context.SECURITY_PRINCIPAL, config.managerDn)
}

@PostMapping("/r5/login")
fun round5SpringBind(@RequestParam username: String, @RequestParam password: String): DirContext {
    val env = Hashtable<String, Any?>()
    // ruleid: kotlin-ldap-injection
    env.put(Context.SECURITY_PRINCIPAL, "uid=$username,ou=people,dc=example,dc=org")
    env.put(Context.SECURITY_CREDENTIALS, password)
    return InitialDirContext(env)
}

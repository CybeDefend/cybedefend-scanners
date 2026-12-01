// Annotated test file for java-ldap-injection. Deliberately vulnerable: do not run.
package com.example.ldap;

import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.filter.EqualsFilter;
import org.springframework.ldap.query.LdapQueryBuilder;
import org.springframework.ldap.support.LdapEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class DirectoryController {
    private DirContext ctx;
    private LdapTemplate ldapTemplate;

    public NamingEnumeration<?> login(HttpServletRequest req) throws Exception {
        String user = req.getParameter("user");
        String filter = "(&(uid=" + user + ")(objectClass=person))";
        // ruleid: java-ldap-injection
        return ctx.search("ou=people,dc=example,dc=com", filter, new SearchControls());
    }

    @GetMapping("/find")
    public Object find(@RequestParam String mail) {
        // ruleid: java-ldap-injection
        return ldapTemplate.search("ou=people", "(mail=" + mail + ")", (Object ctx) -> ctx);
    }

    @GetMapping("/auth")
    public boolean auth(@RequestParam String uid, @RequestParam String pw) {
        // ruleid: java-ldap-injection
        return ldapTemplate.authenticate("", "(uid=" + uid + ")", pw);
    }

    public Object initial(@RequestParam String cn, InitialDirContext dir) throws Exception {
        // ruleid: java-ldap-injection
        return dir.search("dc=example", String.format("(cn=%s)", cn), null);
    }

    // --- negatives ---

    public Object parameterised(HttpServletRequest req) throws Exception {
        String user = req.getParameter("user");
        // ok: java-ldap-injection
        return ctx.search("ou=people", "(uid={0})", new Object[] {user}, new SearchControls());
    }

    public Object encoded(@RequestParam String mail) {
        // ok: java-ldap-injection
        return ldapTemplate.search("ou=people", "(mail=" + LdapEncoder.filterEncode(mail) + ")", (Object ctx) -> ctx);
    }

    public Object filterObject(@RequestParam String uid, @RequestParam String pw) {
        // ok: java-ldap-injection
        return ldapTemplate.authenticate("", new EqualsFilter("uid", uid).encode(), pw);
    }

    public Object builder(@RequestParam String uid) {
        // ok: java-ldap-injection
        return ldapTemplate.search(LdapQueryBuilder.query().where("uid").is(uid), (Object ctx) -> ctx);
    }

    public Object fromConfig(String groupFilter) throws Exception {
        // ok: java-ldap-injection
        return ctx.search("ou=groups", groupFilter, new SearchControls());
    }
}

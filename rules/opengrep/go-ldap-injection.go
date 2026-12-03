//go:build ignore

// Annotated test file for go-ldap-injection. Deliberately vulnerable: do not run.
package sample

import (
	"fmt"
	"net/http"
	"regexp"

	"github.com/gin-gonic/gin"
	"github.com/go-ldap/ldap/v3"
)

var conn *ldap.Conn
var baseDN = "dc=example,dc=com"

func findUser(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	filter := fmt.Sprintf("(&(objectClass=person)(uid=%s))", user)
	// ruleid: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"dn"}, nil)
	conn.Search(req)
}

func findUserConcat(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(mail="+r.URL.Query().Get("mail")+")", nil, nil)
	conn.Search(req)
}

func searchStruct(c *gin.Context) {
	// ruleid: go-ldap-injection
	conn.Search(&ldap.SearchRequest{BaseDN: baseDN, Filter: "(cn=" + c.Query("cn") + ")"})
}

func bindLogin(c *gin.Context) {
	var in struct{ User, Password string }
	c.ShouldBindJSON(&in)
	dn := "uid=" + in.User + ",ou=people," + baseDN
	// ruleid: go-ldap-injection
	conn.Bind(dn, in.Password)
}

func bindLoginEscaped(c *gin.Context) {
	var in struct{ User, Password string }
	c.ShouldBindJSON(&in)
	dn := "uid=" + ldap.EscapeDN(in.User) + ",ou=people," + baseDN
	// ok: go-ldap-injection
	conn.Bind(dn, in.Password)
}

func escaped(w http.ResponseWriter, r *http.Request) {
	filter := fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(r.FormValue("user")))
	// ok: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, nil, nil)
	conn.Search(req)
}

func constant(w http.ResponseWriter, r *http.Request) {
	// ok: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=group)", nil, nil)
	conn.Search(req)
}

func fromConfig(groupFilter string) {
	// A filter from configuration, not from the request.
	// ok: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(&(objectClass=person)"+groupFilter+")", nil, nil)
	conn.Search(req)
}

func serviceBind(w http.ResponseWriter, r *http.Request) {
	// The bind DN and password are the service account's, the password from the form is checked later.
	// ok: go-ldap-injection
	conn.Bind("cn=svc,"+baseDN, r.FormValue("password"))
}

var uidRe = regexp.MustCompile(`^[a-z0-9._-]+$`)

func numeric(w http.ResponseWriter, r *http.Request) {
	n := len(r.FormValue("user"))
	// ok: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uidNumber=%d)", n), nil, nil)
	conn.Search(req)
}

func crossFunction(w http.ResponseWriter, r *http.Request) {
	lookup(r.FormValue("user"))
}

func lookup(user string) {
	// Opengrep's taint analysis is intraprocedural: the request value passed in by crossFunction is not followed.
	// todoruleid: go-ldap-injection
	conn.Search(ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+user+")", nil, nil))
}

// ---- Adversarial cases ----

func r5Login(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	user := r.FormValue("username")
	filter := "(&(objectClass=person)(uid=" + user + "))"
	// ruleid: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"dn"}, nil)
	conn.Search(req)
}

func r5LoginEscaped(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	user := ldap.EscapeFilter(r.FormValue("username"))
	filter := fmt.Sprintf("(&(objectClass=person)(uid=%s))", user)
	// ok: go-ldap-injection
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"dn"}, nil)
	conn.Search(req)
}

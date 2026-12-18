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
	// With --enable-interfile the request value passed in by crossFunction is followed into lookup.
	// ruleid: go-ldap-injection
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

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfLdapInjectionAllowed = []string{"a", "b"}

const xfLdapInjectionPublicHost = "www.example.com"

func xfLdapInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+v+")", nil, nil)
}

func xfLdapInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfLdapInjectionSink(r.URL.Query().Get("v"), w)
}

func xfLdapInjectionIdent(v string) string { return v }

func xfLdapInjectionConst(v string) string { return "fixed" }

func xfLdapInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+xfLdapInjectionIdent(r.URL.Query().Get("v"))+")", nil, nil)
}

func xfLdapInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+xfLdapInjectionConst(r.URL.Query().Get("v"))+")", nil, nil)
}

func xfLdapInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfLdapInjectionAllowed, v) {
		return
	}
	// ok: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+v+")", nil, nil)
}

func xfLdapInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfLdapInjectionClean(r.URL.Query().Get("v"), w)
}

type xfLdapInjectionService struct{}

func (s *xfLdapInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+v+")", nil, nil)
}

func (s *xfLdapInjectionService) Build(v string) string { return "x" + v }

type xfLdapInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfLdapInjectionImpl struct{}

func (xfLdapInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+v+")", nil, nil)
}

type xfLdapInjectionAPI struct {
	svc    *xfLdapInjectionService
	runner xfLdapInjectionRunner
	store  xfLdapInjectionStore
}

func (a *xfLdapInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfLdapInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfLdapInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+v+")", nil, nil)
}

func xfLdapInjectionOuter(v string, w http.ResponseWriter) { xfLdapInjectionInner(v, w) }

func xfLdapInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfLdapInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfLdapInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+row.Name+")", nil, nil)
}

func (a *xfLdapInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+built+")", nil, nil)
}

// A helper that reads the request for the handlers.
func xfLdapInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfLdapInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfLdapInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+xfLdapInjectionParam(r)+")", nil, nil)
}

func (a *xfLdapInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+v+")", nil, nil)
}

// A function that returns an *http.Response works on an outgoing request.
func xfLdapInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-ldap-injection
	ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+r.URL.Query().Get("v")+")", nil, nil)
	return nil, nil
}

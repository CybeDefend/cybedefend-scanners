//go:build ignore

// Annotated test file for go-host-header-link-poisoning. Deliberately vulnerable: do not run.
package account

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/smtp"

	"github.com/gin-gonic/gin"
	"gopkg.in/gomail.v2"
)

var resetTmpl = template.Must(template.New("r").Parse(`<a href="{{.URL}}">Reset</a>`))

func forgot(w http.ResponseWriter, r *http.Request) {
	email := r.FormValue("email")
	token := newToken()
	link := fmt.Sprintf("https://%s/reset?token=%s", r.Host, token)
	msg := []byte("Subject: Reset\r\n\r\nReset here: " + link)
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{email}, msg)
	var buf bytes.Buffer
	resetTmpl.Execute(&buf, map[string]string{"URL": "https://" + r.Header.Get("X-Forwarded-Host") + "/verify/" + token})
	m := gomail.NewMessage()
	// ruleid: go-host-header-link-poisoning
	m.SetBody("text/html", buf.String())
	// ruleid: go-host-header-link-poisoning
	sendPasswordResetEmail(email, "https://"+r.Host+"/reset/"+token)
	// ok: go-host-header-link-poisoning
	sendPasswordResetEmail(email, cfg.PublicURL+"/reset/"+token)
	// ok: go-host-header-link-poisoning
	m.SetBody("text/plain", "Hello "+email)
	// ok: go-host-header-link-poisoning
	log.Printf("reset from %s", r.Host)
	// ok: go-host-header-link-poisoning
	http.Redirect(w, r, "https://"+r.Host+"/done", http.StatusFound)
}

func invite(c *gin.Context) {
	url := "https://" + c.Request.Host + "/join/" + c.Param("code")
	// ruleid: go-host-header-link-poisoning
	mailer.SendInvitationEmail(c.PostForm("email"), url)
	// ok: go-host-header-link-poisoning
	c.JSON(200, gin.H{"url": url})
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfHostHeaderLinkPoisoningAllowed = []string{"a", "b"}

const xfHostHeaderLinkPoisoningPublicHost = "www.example.com"

func xfHostHeaderLinkPoisoningSink(v string, w http.ResponseWriter) {
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+v+"/reset"))
}

func xfHostHeaderLinkPoisoningHandlerA(w http.ResponseWriter, r *http.Request) {
	xfHostHeaderLinkPoisoningSink(r.Host, w)
}

func xfHostHeaderLinkPoisoningIdent(v string) string { return v }

func xfHostHeaderLinkPoisoningConst(v string) string { return "fixed" }

func xfHostHeaderLinkPoisoningHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+xfHostHeaderLinkPoisoningIdent(r.Host)+"/reset"))
}

func xfHostHeaderLinkPoisoningHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+xfHostHeaderLinkPoisoningConst(r.Host)+"/reset"))
}

func xfHostHeaderLinkPoisoningClean(v string, w http.ResponseWriter) {
	v = xfHostHeaderLinkPoisoningPublicHost
	// ok: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+v+"/reset"))
}

func xfHostHeaderLinkPoisoningHandlerD(w http.ResponseWriter, r *http.Request) {
	xfHostHeaderLinkPoisoningClean(r.Host, w)
}

type xfHostHeaderLinkPoisoningService struct{}

func (s *xfHostHeaderLinkPoisoningService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+v+"/reset"))
}

func (s *xfHostHeaderLinkPoisoningService) Build(v string) string { return "x" + v }

type xfHostHeaderLinkPoisoningRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfHostHeaderLinkPoisoningImpl struct{}

func (xfHostHeaderLinkPoisoningImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+v+"/reset"))
}

type xfHostHeaderLinkPoisoningAPI struct {
	svc    *xfHostHeaderLinkPoisoningService
	runner xfHostHeaderLinkPoisoningRunner
	store  xfHostHeaderLinkPoisoningStore
}

func (a *xfHostHeaderLinkPoisoningAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.Host, w)
}

func (a *xfHostHeaderLinkPoisoningAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.Host, w)
}

func xfHostHeaderLinkPoisoningInner(v string, w http.ResponseWriter) {
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+v+"/reset"))
}

func xfHostHeaderLinkPoisoningOuter(v string, w http.ResponseWriter) {
	xfHostHeaderLinkPoisoningInner(v, w)
}

func xfHostHeaderLinkPoisoningHandlerF(w http.ResponseWriter, r *http.Request) {
	xfHostHeaderLinkPoisoningOuter(r.Host, w)
}

func (a *xfHostHeaderLinkPoisoningAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.Host)
	if err != nil {
		return
	}
	// ok: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+row.Name+"/reset"))
}

func (a *xfHostHeaderLinkPoisoningAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.Host)
	// ruleid: go-host-header-link-poisoning
	smtp.SendMail("localhost:25", nil, "noreply@example.com", []string{"a@example.com"}, []byte("https://"+built+"/reset"))
}

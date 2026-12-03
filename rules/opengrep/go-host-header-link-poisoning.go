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

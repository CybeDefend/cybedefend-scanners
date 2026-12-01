//go:build ignore

// Annotated test file for go-tls-insecure-skip-verify. Deliberately vulnerable: do not run.
package sample

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
)

func client() *http.Client {
	tr := &http.Transport{
		// ruleid: go-tls-insecure-skip-verify
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{Transport: tr}
}

func multiLine() *tls.Config {
	// ruleid: go-tls-insecure-skip-verify
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
}

func assigned(cfg *tls.Config) {
	// ruleid: go-tls-insecure-skip-verify
	cfg.InsecureSkipVerify = true
}

func defaultTransport() {
	// ruleid: go-tls-insecure-skip-verify
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
}

func fromFlag(insecure bool) *tls.Config {
	// An operator option, off by default.
	// ok: go-tls-insecure-skip-verify
	return &tls.Config{InsecureSkipVerify: insecure}
}

func explicitFalse() *tls.Config {
	// ok: go-tls-insecure-skip-verify
	return &tls.Config{InsecureSkipVerify: false}
}

func pinned(pool *x509.CertPool) *tls.Config {
	// Chain checking is replaced by an explicit pin check.
	// ok: go-tls-insecure-skip-verify
	return &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: verifyPin}
}

func privateCA(pool *x509.CertPool) *tls.Config {
	// ok: go-tls-insecure-skip-verify
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

func optIn(settings Settings) *tls.Config {
	if settings.SkipVerify {
		// The operator turned verification off explicitly in the settings.
		// ok: go-tls-insecure-skip-verify
		return &tls.Config{InsecureSkipVerify: true}
	}
	return &tls.Config{}
}

func (c *client) withHTTPClient(ctx context.Context) context.Context {
	if !c.skipVerify {
		return ctx
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Reached only when the operator set skip-verify for this forge.
	// ok: go-tls-insecure-skip-verify
	transport.TLSClientConfig.InsecureSkipVerify = true
	return context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Transport: transport})
}

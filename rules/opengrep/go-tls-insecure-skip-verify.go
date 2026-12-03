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

// ---- Adversarial cases ----

func r5SwitchOptIn(skipVerify bool, caCert string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case skipVerify:
		// The operator asked for it with an explicit flag.
		// ok: go-tls-insecure-skip-verify
		cfg.InsecureSkipVerify = true
	case caCert != "":
		cfg.RootCAs = loadPool(caCert)
	}
	return cfg
}

func r5SSLMode(sslmode string) *tls.Config {
	cfg := &tls.Config{}
	switch sslmode {
	case "allow", "prefer":
		// The connection string selected a mode that does not verify.
		// ok: go-tls-insecure-skip-verify
		cfg.InsecureSkipVerify = true
	case "verify-full":
		cfg.ServerName = host
	}
	return cfg
}

func r5Strict(conf *Settings) *tls.Config {
	if !conf.StrictValidation {
		// ok: go-tls-insecure-skip-verify
		return &tls.Config{InsecureSkipVerify: true}
	}
	return &tls.Config{}
}

func r5Always() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// ruleid: go-tls-insecure-skip-verify
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: tr}
}

func r5UnrelatedCondition(retries int) *tls.Config {
	cfg := &tls.Config{}
	if retries > 0 {
		// The condition says nothing about verification.
		// ruleid: go-tls-insecure-skip-verify
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

func r5Pointer() *tls.Config {
	// ruleid: go-tls-insecure-skip-verify
	return &tls.Config{
		ServerName:         "internal",
		InsecureSkipVerify: true,
	}
}

// A name that says "insecure" proves nothing about where the value is used: on real code such a
// helper was called for every connection, so the rule keeps reporting it.
var insecureTransport = &http.Transport{
	// ruleid: go-tls-insecure-skip-verify
	TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
}

func newInsecureClient() *http.Client {
	// ruleid: go-tls-insecure-skip-verify
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

var defaultTransport = &http.Transport{
	// ruleid: go-tls-insecure-skip-verify
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}

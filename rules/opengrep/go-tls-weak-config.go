//go:build ignore

// Annotated test file for go-tls-weak-config. Deliberately vulnerable: do not run.
package sample

import "crypto/tls"

func legacy() *tls.Config {
	// ruleid: go-tls-weak-config
	return &tls.Config{MinVersion: tls.VersionTLS10}
}

func ssl3() *tls.Config {
	// ruleid: go-tls-weak-config
	return &tls.Config{MinVersion: tls.VersionSSL30}
}

func capped(cfg *tls.Config) {
	// ruleid: go-tls-weak-config
	cfg.MaxVersion = tls.VersionTLS11
}

func ciphers() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			// ruleid: go-tls-weak-config
			tls.TLS_RSA_WITH_RC4_128_SHA,
			// ruleid: go-tls-weak-config
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		},
	}
}

func modern() *tls.Config {
	// ok: go-tls-weak-config
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

func tls13(cfg *tls.Config) {
	// ok: go-tls-weak-config
	cfg.MinVersion = tls.VersionTLS13
}

func goodSuite() []uint16 {
	// ok: go-tls-weak-config
	return []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
}

func fromSetting(cfg *tls.Config, minVer string) {
	// The operator picks the version in the configuration.
	switch minVer {
	case "1.0":
		// ok: go-tls-weak-config
		cfg.MinVersion = tls.VersionTLS10
	case "1.2":
		cfg.MinVersion = tls.VersionTLS12
	}
}

// A name -> id lookup table is not a use of the suites.
var suites = map[string]uint16{
	// ok: go-tls-weak-config
	"TLS_RSA_WITH_RC4_128_SHA": tls.TLS_RSA_WITH_RC4_128_SHA,
}

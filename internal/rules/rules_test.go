// Package rules checks the Opengrep rules the opengrep image bundles.
package rules

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// dir is rules/opengrep, from this package's directory.
var dir = filepath.Join("..", "..", "rules", "opengrep")

// wantIDs are the bundled rules: adding or removing one is a deliberate change.
var wantIDs = []string{
	"c-access-toctou",
	"c-alloca-variable-size",
	"c-archive-extract-unsafe",
	"c-buffer-overflow-tainted-copy",
	"c-buffer-overflow-tainted-length",
	"c-chroot-without-chdir",
	"c-cipher-ecb-mode",
	"c-command-injection",
	"c-command-injection-local-input",
	"c-double-free",
	"c-format-string-injection",
	"c-format-string-non-literal",
	"c-gets",
	"c-hardcoded-crypto-key",
	"c-insecure-cipher-algorithm",
	"c-insecure-random",
	"c-insecure-temp-file",
	"c-memset-sensitive-dead-store",
	"c-path-traversal",
	"c-realloc-same-pointer",
	"c-scanf-unbounded-string",
	"c-setuid-unchecked-return",
	"c-sql-injection",
	"c-tls-verification-disabled",
	"c-unbounded-string-copy",
	"c-use-after-free",
	"c-weak-hash-signature",
	"c-weak-rsa-key",
	"c-weak-tls-config",
	"c-xml-external-entities",
	"csharp-antiforgery-disabled",
	"csharp-code-injection",
	"csharp-command-injection",
	"csharp-cookie-missing-httponly",
	"csharp-cookie-missing-secure",
	"csharp-cors-credentials-any-origin",
	"csharp-crypto-gcm-nonce-reuse",
	"csharp-crypto-gcm-short-tag",
	"csharp-csv-formula-injection",
	"csharp-decompression-bomb",
	"csharp-developer-exception-page",
	"csharp-directory-browsing-enabled",
	"csharp-hardcoded-crypto-key",
	"csharp-host-header-link-poisoning",
	"csharp-identity-lockout-disabled",
	"csharp-insecure-deserialization",
	"csharp-jwt-hardcoded-secret",
	"csharp-jwt-issuer-audience-validation-disabled",
	"csharp-jwt-lifetime-validation-disabled",
	"csharp-jwt-signature-validation-disabled",
	"csharp-ldap-injection",
	"csharp-mass-assignment",
	"csharp-mcp-tool-command-injection",
	"csharp-mcp-tool-path-traversal",
	"csharp-mcp-tool-sql-injection",
	"csharp-mcp-tool-ssrf",
	"csharp-mongodb-injection",
	"csharp-newtonsoft-typenamehandling",
	"csharp-open-redirect",
	"csharp-path-traversal",
	"csharp-regex-injection",
	"csharp-regex-redos",
	"csharp-sql-injection",
	"csharp-ssrf",
	"csharp-timing-unsafe-secret-comparison",
	"csharp-tls-certificate-validation-disabled",
	"csharp-unsafe-reflection",
	"csharp-weak-cipher",
	"csharp-weak-password-hash",
	"csharp-weak-random-secret",
	"csharp-weak-rsa-key",
	"csharp-weak-rsa-padding",
	"csharp-weak-tls-version",
	"csharp-xml-dtd-processing-enabled",
	"csharp-xpath-injection",
	"csharp-xss-raw-html",
	"csharp-xxe-xml-resolver",
	"csharp-zip-slip",
	"elixir-atom-exhaustion",
	"elixir-cipher-ecb-mode",
	"elixir-code-injection",
	"elixir-command-injection",
	"elixir-cookie-security-disabled",
	"elixir-csv-formula-injection",
	"elixir-decompression-bomb",
	"elixir-host-header-link-poisoning",
	"elixir-insecure-deserialization",
	"elixir-insecure-random-token",
	"elixir-jwt-hardcoded-secret",
	"elixir-open-redirect",
	"elixir-path-traversal",
	"elixir-phoenix-csrf-protection-missing",
	"elixir-phoenix-hardcoded-secret-key-base",
	"elixir-phoenix-heex-raw-output",
	"elixir-phoenix-xss",
	"elixir-regex-injection",
	"elixir-regex-redos",
	"elixir-sql-injection",
	"elixir-ssh-insecure-host-key",
	"elixir-ssrf",
	"elixir-timing-unsafe-secret-comparison",
	"elixir-tls-verification-disabled",
	"elixir-unsafe-reflection",
	"elixir-weak-cipher",
	"elixir-weak-hash-algorithm",
	"elixir-weak-password-hash",
	"elixir-weak-tls-version",
	"go-archive-zip-slip",
	"go-argument-injection",
	"go-code-injection",
	"go-cookie-missing-httponly",
	"go-cookie-missing-secure",
	"go-cors-credentials-any-origin",
	"go-crypto-gcm-nonce-reuse",
	"go-crypto-gcm-short-tag",
	"go-csv-formula-injection",
	"go-decompression-bomb",
	"go-exec-command-injection",
	"go-exec-command-shell",
	"go-grpc-insecure-connection",
	"go-hardcoded-crypto-key",
	"go-host-header-link-poisoning",
	"go-http-server-no-timeout",
	"go-insecure-temp-file",
	"go-jwt-hardcoded-key",
	"go-jwt-none-algorithm",
	"go-jwt-parse-unverified",
	"go-ldap-injection",
	"go-math-rand-secret",
	"go-mcp-tool-command-injection",
	"go-mcp-tool-path-traversal",
	"go-mcp-tool-sql-injection",
	"go-mcp-tool-ssrf",
	"go-open-redirect",
	"go-path-traversal",
	"go-pprof-exposed",
	"go-sql-injection",
	"go-ssh-insecure-host-key",
	"go-ssrf",
	"go-template-injection",
	"go-template-trusted-type-tainted",
	"go-text-template-http-response",
	"go-timing-unsafe-secret-comparison",
	"go-tls-insecure-skip-verify",
	"go-tls-weak-config",
	"go-weak-cipher",
	"go-weak-password-hash",
	"go-weak-rsa-key",
	"go-websocket-any-origin",
	"go-world-writable-permissions",
	"go-xss-response-writer",
	"java-android-log-sensitive-data",
	"java-android-pending-intent-implicit-mutable",
	"java-android-sqlite-injection",
	"java-android-webview-file-access",
	"java-android-webview-javascript-interface",
	"java-android-webview-load-intent-url",
	"java-android-webview-ssl-error-proceed",
	"java-android-world-readable-mode",
	"java-command-injection",
	"java-cookie-missing-secure-httponly",
	"java-cors-origin-reflection",
	"java-crypto-gcm-nonce-reuse",
	"java-crypto-gcm-short-tag",
	"java-crypto-insecure-mode",
	"java-crypto-pbkdf2-low-iteration-count",
	"java-crypto-static-iv",
	"java-crypto-weak-cipher",
	"java-crypto-weak-key-size",
	"java-csv-formula-injection",
	"java-decompression-bomb",
	"java-expression-injection",
	"java-hardcoded-crypto-key",
	"java-host-header-link-poisoning",
	"java-http-response-splitting",
	"java-insecure-random",
	"java-jackson-unsafe-default-typing",
	"java-jndi-injection",
	"java-jwt-hardcoded-secret",
	"java-jwt-signature-not-verified",
	"java-ldap-anonymous-bind",
	"java-ldap-injection",
	"java-ldap-returning-objects",
	"java-mcp-tool-command-injection",
	"java-mcp-tool-path-traversal",
	"java-mcp-tool-sql-injection",
	"java-mcp-tool-ssrf",
	"java-mongodb-injection",
	"java-open-redirect",
	"java-partial-path-traversal",
	"java-path-traversal",
	"java-reflected-xss",
	"java-regex-injection",
	"java-regex-redos",
	"java-runtime-exec-concat",
	"java-spring-actuator-exposed",
	"java-spring-actuator-permit-all",
	"java-spring-cors-credentials-any-origin",
	"java-spring-csrf-disabled",
	"java-sql-injection",
	"java-ssh-insecure-host-key",
	"java-ssrf",
	"java-template-injection",
	"java-timing-unsafe-secret-comparison",
	"java-tls-hostname-verification-disabled",
	"java-tls-trust-all-certificates",
	"java-unsafe-deserialization",
	"java-unsafe-reflection",
	"java-weak-hash",
	"java-weak-password-hash",
	"java-weak-tls-protocol",
	"java-world-writable-file",
	"java-xpath-injection",
	"java-xslt-injection",
	"java-xxe-unsafe-parser",
	"java-zip-slip",
	"javascript-angular-bypass-sanitizer",
	"javascript-aws-cdk-s3-public-access",
	"javascript-aws-s3-public-acl",
	"javascript-browser-open-redirect",
	"javascript-child-process-exec-concat",
	"javascript-cleartext-websocket",
	"javascript-cookie-insecure-flags",
	"javascript-cors-permissive-origin",
	"javascript-crypto-gcm-nonce-reuse",
	"javascript-crypto-gcm-short-tag",
	"javascript-crypto-static-iv",
	"javascript-csv-formula-injection",
	"javascript-decompression-bomb",
	"javascript-electron-insecure-webpreferences",
	"javascript-electron-open-external-untrusted",
	"javascript-electron-permission-handler-allow-all",
	"javascript-eval",
	"javascript-express-reflected-xss",
	"javascript-hardcoded-crypto-key",
	"javascript-hardcoded-secret",
	"javascript-headless-browser-injection",
	"javascript-helmet-protection-disabled",
	"javascript-host-header-link-poisoning",
	"javascript-innerhtml-assignment",
	"javascript-insecure-deserialization",
	"javascript-insecure-randomness",
	"javascript-jwt-decode-without-verify",
	"javascript-jwt-expiration-not-verified",
	"javascript-jwt-verification-disabled",
	"javascript-ldap-injection",
	"javascript-llm-hardcoded-api-key",
	"javascript-llm-output-injection",
	"javascript-llm-output-xss",
	"javascript-llm-prompt-injection-system-message",
	"javascript-mcp-tool-path-traversal",
	"javascript-mcp-tool-ssrf",
	"javascript-mongodb-operator-injection",
	"javascript-mongodb-where-injection",
	"javascript-node-vm-code-injection",
	"javascript-open-redirect",
	"javascript-path-traversal",
	"javascript-postmessage-origin-check",
	"javascript-postmessage-wildcard-origin",
	"javascript-prototype-pollution",
	"javascript-react-xss",
	"javascript-regex-injection",
	"javascript-regex-redos",
	"javascript-require-injection",
	"javascript-sql-injection",
	"javascript-ssrf",
	"javascript-template-autoescape-disabled",
	"javascript-template-injection",
	"javascript-timing-unsafe-secret-comparison",
	"javascript-tls-verification-disabled",
	"javascript-weak-cipher",
	"javascript-weak-crypto-key-size",
	"javascript-weak-password-hash",
	"javascript-weak-tls-version",
	"javascript-xpath-injection",
	"javascript-xxe-libxml-noent",
	"javascript-zip-slip",
	"kotlin-android-log-sensitive-data",
	"kotlin-android-pending-intent-implicit-mutable",
	"kotlin-android-sqlite-injection",
	"kotlin-android-webview-file-access",
	"kotlin-android-webview-javascript-interface",
	"kotlin-android-webview-load-intent-url",
	"kotlin-android-webview-ssl-error-proceed",
	"kotlin-android-world-readable-mode",
	"kotlin-command-injection",
	"kotlin-cookie-missing-secure-httponly",
	"kotlin-cors-origin-reflection",
	"kotlin-crypto-gcm-nonce-reuse",
	"kotlin-crypto-gcm-short-tag",
	"kotlin-crypto-insecure-mode",
	"kotlin-crypto-pbkdf2-low-iteration-count",
	"kotlin-crypto-static-iv",
	"kotlin-crypto-weak-cipher",
	"kotlin-crypto-weak-key-size",
	"kotlin-csv-formula-injection",
	"kotlin-decompression-bomb",
	"kotlin-expression-injection",
	"kotlin-gradle-hardcoded-credentials",
	"kotlin-hardcoded-crypto-key",
	"kotlin-host-header-link-poisoning",
	"kotlin-http-response-splitting",
	"kotlin-insecure-random",
	"kotlin-jackson-unsafe-default-typing",
	"kotlin-jndi-injection",
	"kotlin-jwt-hardcoded-secret",
	"kotlin-jwt-signature-not-verified",
	"kotlin-ldap-anonymous-bind",
	"kotlin-ldap-injection",
	"kotlin-ldap-returning-objects",
	"kotlin-mcp-tool-command-injection",
	"kotlin-mcp-tool-path-traversal",
	"kotlin-mcp-tool-sql-injection",
	"kotlin-mcp-tool-ssrf",
	"kotlin-mongodb-injection",
	"kotlin-open-redirect",
	"kotlin-partial-path-traversal",
	"kotlin-path-traversal",
	"kotlin-reflected-xss",
	"kotlin-regex-injection",
	"kotlin-regex-redos",
	"kotlin-runtime-exec-concat",
	"kotlin-spring-actuator-permit-all",
	"kotlin-spring-cors-credentials-any-origin",
	"kotlin-spring-csrf-disabled",
	"kotlin-sql-injection",
	"kotlin-ssh-insecure-host-key",
	"kotlin-ssrf",
	"kotlin-template-injection",
	"kotlin-timing-unsafe-secret-comparison",
	"kotlin-tls-hostname-verification-disabled",
	"kotlin-tls-trust-all-certificates",
	"kotlin-unsafe-deserialization",
	"kotlin-unsafe-reflection",
	"kotlin-weak-hash",
	"kotlin-weak-password-hash",
	"kotlin-weak-tls-protocol",
	"kotlin-world-writable-file",
	"kotlin-xpath-injection",
	"kotlin-xslt-injection",
	"kotlin-xxe-unsafe-parser",
	"kotlin-zip-slip",
	"php-base-convert-random-token",
	"php-csv-formula-injection",
	"php-decompression-bomb",
	"php-eval-non-literal",
	"php-hardcoded-crypto-key",
	"php-host-header-link-poisoning",
	"php-insecure-random-token",
	"php-jwt-hardcoded-secret",
	"php-laravel-mass-assignment",
	"php-laravel-open-redirect",
	"php-laravel-sql-injection",
	"php-laravel-unique-rule-ignore-injection",
	"php-loose-hash-comparison",
	"php-openssl-static-iv",
	"php-phpinfo-exposure",
	"php-regex-eval-modifier",
	"php-regex-redos",
	"php-symfony-csrf-protection-disabled",
	"php-symfony-doctrine-sql-injection",
	"php-symfony-open-redirect",
	"php-tainted-code-injection",
	"php-tainted-command-injection",
	"php-tainted-cors-origin",
	"php-tainted-file-inclusion",
	"php-tainted-ldap-injection",
	"php-tainted-mail-additional-parameters",
	"php-tainted-mail-header-injection",
	"php-tainted-mongodb-injection",
	"php-tainted-open-redirect",
	"php-tainted-path-traversal",
	"php-tainted-regex-injection",
	"php-tainted-session-key",
	"php-tainted-sql-injection",
	"php-tainted-ssrf",
	"php-tainted-template-injection",
	"php-tainted-unserialize",
	"php-tainted-variable-extraction",
	"php-tainted-xpath-injection",
	"php-tainted-xss",
	"php-timing-unsafe-secret-comparison",
	"php-tls-verification-disabled",
	"php-unrestricted-file-upload",
	"php-unserialize-unrestricted",
	"php-weak-cipher",
	"php-weak-password-hash",
	"php-weak-tls-version",
	"php-wordpress-ajax-missing-capability-check",
	"php-wordpress-ajax-missing-nonce",
	"php-wordpress-privilege-escalation",
	"php-xxe-entity-substitution",
	"python-cipher-ecb-mode",
	"python-cipher-mode-without-authentication",
	"python-cleartext-transport",
	"python-cookie-security-disabled",
	"python-cors-wildcard-with-credentials",
	"python-crypto-gcm-nonce-reuse",
	"python-crypto-gcm-short-tag",
	"python-crypto-static-iv",
	"python-csrf-protection-disabled",
	"python-csv-formula-injection",
	"python-decompression-bomb",
	"python-django-insecure-settings",
	"python-django-mass-assignment",
	"python-django-sql-injection",
	"python-django-xss",
	"python-eval",
	"python-exec",
	"python-file-permissions-world-writable",
	"python-flask-debug-true",
	"python-flask-xss",
	"python-format-string-injection",
	"python-hardcoded-crypto-key",
	"python-hardcoded-framework-secret-key",
	"python-host-header-link-poisoning",
	"python-huggingface-trust-remote-code",
	"python-insecure-cipher-algorithm",
	"python-insecure-random-token",
	"python-jwt-decode-without-verification",
	"python-jwt-hardcoded-secret",
	"python-jwt-none-algorithm",
	"python-langchain-dangerous-tools",
	"python-ldap-injection",
	"python-llm-output-code-injection",
	"python-llm-output-sql-injection",
	"python-llm-prompt-injection-system-message",
	"python-logging-sensitive-data",
	"python-mcp-tool-code-injection",
	"python-mcp-tool-command-injection",
	"python-mcp-tool-path-traversal",
	"python-mcp-tool-sql-injection",
	"python-mcp-tool-ssrf",
	"python-mongodb-injection",
	"python-open-redirect",
	"python-os-command-injection",
	"python-paramiko-auto-add-host-key",
	"python-path-traversal",
	"python-pickle-loads",
	"python-regex-injection",
	"python-regex-redos",
	"python-sql-string-format",
	"python-sqlalchemy-text-injection",
	"python-ssrf",
	"python-subprocess-shell-true",
	"python-tarfile-unsafe-extraction",
	"python-tempfile-mktemp",
	"python-template-autoescape-disabled",
	"python-template-injection",
	"python-timing-unsafe-secret-comparison",
	"python-tls-verification-disabled",
	"python-torch-load-without-weights-only",
	"python-unsafe-reflection",
	"python-untrusted-model-deserialization",
	"python-weak-crypto-key-size",
	"python-weak-hash-algorithm",
	"python-weak-password-hash",
	"python-weak-tls-version",
	"python-xml-external-entities",
	"python-xpath-injection",
	"python-xss-html-response",
	"python-yaml-full-loader",
	"python-yaml-unsafe-load",
	"python-zip-slip",
	"ruby-code-injection",
	"ruby-command-injection",
	"ruby-csv-formula-injection",
	"ruby-decompression-bomb",
	"ruby-hardcoded-crypto-key",
	"ruby-host-header-link-poisoning",
	"ruby-insecure-random-token",
	"ruby-jwt-hardcoded-secret",
	"ruby-jwt-unverified-decode",
	"ruby-ldap-injection",
	"ruby-path-traversal",
	"ruby-rails-cookie-serializer-marshal",
	"ruby-rails-csrf-protection-disabled",
	"ruby-rails-detailed-exceptions",
	"ruby-rails-erb-reflected-xss",
	"ruby-rails-erb-unescaped-output",
	"ruby-rails-force-ssl-disabled",
	"ruby-rails-hardcoded-http-basic-auth",
	"ruby-rails-hardcoded-secret-key-base",
	"ruby-rails-insecure-cookie",
	"ruby-rails-json-html-escape-disabled",
	"ruby-rails-mass-assignment",
	"ruby-rails-open-redirect",
	"ruby-rails-render-path-injection",
	"ruby-rails-sql-injection",
	"ruby-rails-template-injection",
	"ruby-rails-xss",
	"ruby-regex-injection",
	"ruby-regex-redos",
	"ruby-rsa-weak-key-size",
	"ruby-ssh-insecure-host-key",
	"ruby-ssl-verify-disabled",
	"ruby-ssrf",
	"ruby-timing-unsafe-secret-comparison",
	"ruby-unsafe-deserialization",
	"ruby-unsafe-reflection",
	"ruby-weak-cipher",
	"ruby-weak-password-hash",
	"ruby-weak-tls-version",
	"ruby-xml-external-entities",
	"ruby-xpath-injection",
	"ruby-zip-slip",
	"rust-archive-zip-slip",
	"rust-command-injection",
	"rust-command-shell",
	"rust-cookie-security-disabled",
	"rust-cors-credentials-any-origin",
	"rust-crypto-static-nonce",
	"rust-csv-formula-injection",
	"rust-decompression-bomb",
	"rust-file-permissions-world-writable",
	"rust-hardcoded-cookie-key",
	"rust-insecure-cipher-algorithm",
	"rust-insecure-random-token",
	"rust-jwt-expiry-validation-disabled",
	"rust-jwt-hardcoded-secret",
	"rust-jwt-verification-disabled",
	"rust-ldap-injection",
	"rust-open-redirect",
	"rust-path-traversal",
	"rust-regex-injection",
	"rust-sql-injection",
	"rust-ssh-host-key-not-verified",
	"rust-ssrf",
	"rust-template-autoescape-disabled",
	"rust-template-injection",
	"rust-timing-unsafe-secret-comparison",
	"rust-tls-verification-disabled",
	"rust-weak-crypto-key-size",
	"rust-weak-hash-algorithm",
	"rust-weak-password-hash",
	"rust-weak-tls-version",
	"rust-xss",
	"scala-code-injection",
	"scala-command-injection",
	"scala-cookie-missing-secure-httponly",
	"scala-crypto-insecure-mode",
	"scala-crypto-static-iv",
	"scala-crypto-weak-cipher",
	"scala-crypto-weak-key-size",
	"scala-csv-formula-injection",
	"scala-decompression-bomb",
	"scala-hardcoded-crypto-key",
	"scala-insecure-random",
	"scala-jackson-unsafe-default-typing",
	"scala-jwt-hardcoded-secret",
	"scala-jwt-signature-not-verified",
	"scala-ldap-injection",
	"scala-open-redirect",
	"scala-partial-path-traversal",
	"scala-path-traversal",
	"scala-play-csrf-protection-disabled",
	"scala-play-insecure-session-cookie",
	"scala-regex-injection",
	"scala-regex-redos",
	"scala-sql-injection",
	"scala-ssrf",
	"scala-template-injection",
	"scala-timing-unsafe-secret-comparison",
	"scala-tls-hostname-verification-disabled",
	"scala-tls-trust-all-certificates",
	"scala-unsafe-deserialization",
	"scala-unsafe-reflection",
	"scala-weak-password-hash",
	"scala-weak-tls-protocol",
	"scala-world-writable-file",
	"scala-xml-external-entities",
	"scala-xpath-injection",
	"scala-xss-raw-html",
	"scala-zip-slip",
	"swift-archive-extract-path-traversal",
	"swift-cipher-ecb-mode",
	"swift-command-injection",
	"swift-hardcoded-crypto-key",
	"swift-insecure-deserialization",
	"swift-insecure-random-token",
	"swift-jwt-hardcoded-secret",
	"swift-keychain-accessible-always",
	"swift-logging-sensitive-data",
	"swift-open-redirect",
	"swift-path-traversal",
	"swift-predicate-format-injection",
	"swift-regex-injection",
	"swift-regex-redos",
	"swift-sql-injection",
	"swift-ssrf",
	"swift-timing-unsafe-secret-comparison",
	"swift-tls-verification-disabled",
	"swift-uiwebview-usage",
	"swift-userdefaults-sensitive-data",
	"swift-vapor-cookie-insecure",
	"swift-vapor-cors-credentials-any-origin",
	"swift-weak-cipher",
	"swift-weak-hash-algorithm",
	"swift-weak-password-hash",
	"swift-weak-tls-version",
	"swift-webview-insecure-configuration",
	"swift-webview-script-injection",
	"swift-xml-external-entities",
}

type rule struct {
	ID        string         `yaml:"id"`
	Message   string         `yaml:"message"`
	Languages []string       `yaml:"languages"`
	Severity  string         `yaml:"severity"`
	Metadata  map[string]any `yaml:"metadata"`
}

type ruleFile struct {
	path  string
	rules []rule
}

func ruleFiles(t *testing.T) []ruleFile {
	t.Helper()
	var paths []string
	for _, ext := range []string{"*.yaml", "*.yml"} {
		m, err := filepath.Glob(filepath.Join(dir, ext))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, m...)
	}
	if len(paths) == 0 {
		t.Fatalf("no rules in %s", dir)
	}
	sort.Strings(paths)
	out := make([]ruleFile, 0, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Rules []rule `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if len(doc.Rules) == 0 {
			t.Errorf("%s: no rules", p)
		}
		out = append(out, ruleFile{path: p, rules: doc.Rules})
	}
	return out
}

var cweRe = regexp.MustCompile(`^CWE-\d+`)

// cwes returns metadata.cwe as a list, whether written as a string or a list.
func cwes(v any) []string {
	switch c := v.(type) {
	case string:
		return []string{c}
	case []any:
		out := make([]string, 0, len(c))
		for _, e := range c {
			s, _ := e.(string)
			out = append(out, s)
		}
		return out
	}
	return nil
}

func TestEveryBundledRuleCarriesApacheLicense(t *testing.T) {
	for _, f := range ruleFiles(t) {
		for _, r := range f.rules {
			where := f.path + ": " + r.ID
			if r.ID == "" {
				t.Errorf("%s: a rule has no id", f.path)
			}
			if strings.TrimSpace(r.Message) == "" {
				t.Errorf("%s: no message", where)
			}
			if len(r.Languages) == 0 {
				t.Errorf("%s: no languages", where)
			}
			switch r.Severity {
			case "ERROR", "WARNING", "INFO":
			default:
				t.Errorf("%s: severity %q, want ERROR, WARNING or INFO", where, r.Severity)
			}
			cs := cwes(r.Metadata["cwe"])
			if len(cs) == 0 {
				t.Errorf("%s: no metadata.cwe", where)
			}
			for _, c := range cs {
				if !cweRe.MatchString(c) {
					t.Errorf("%s: metadata.cwe %q does not start with CWE-<n>", where, c)
				}
			}
			sev, ok := r.Metadata["security-severity"].(string)
			if !ok {
				t.Errorf("%s: metadata.security-severity is %v, want a quoted number", where, r.Metadata["security-severity"])
			} else if v, err := strconv.ParseFloat(sev, 64); err != nil || v <= 0 || v > 10 {
				t.Errorf("%s: metadata.security-severity %q is not a number in (0, 10]", where, sev)
			}
			if lic, _ := r.Metadata["license"].(string); lic != "Apache-2.0" {
				t.Errorf("%s: metadata.license %q, want Apache-2.0", where, r.Metadata["license"])
			}
		}
	}
}

func TestRuleIdsAreTheListedOnes(t *testing.T) {
	var got []string
	seen := map[string]bool{}
	for _, f := range ruleFiles(t) {
		for _, r := range f.rules {
			if seen[r.ID] {
				t.Errorf("rule id %q is declared twice", r.ID)
			}
			seen[r.ID] = true
			got = append(got, r.ID)
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(wantIDs, ",") {
		t.Errorf("rule ids = %v\nwant %v", got, wantIDs)
	}
}

func TestEveryRuleHasAnAnnotatedTestFile(t *testing.T) {
	for _, f := range ruleFiles(t) {
		base := strings.TrimSuffix(f.path, filepath.Ext(f.path))
		siblings, err := filepath.Glob(base + ".*")
		if err != nil {
			t.Fatal(err)
		}
		var text strings.Builder
		for _, s := range siblings {
			if ext := filepath.Ext(s); ext == ".yaml" || ext == ".yml" {
				continue
			}
			data, err := os.ReadFile(s)
			if err != nil {
				t.Fatal(err)
			}
			text.Write(data)
			text.WriteString("\n")
		}
		for _, r := range f.rules {
			for _, tag := range []string{"ruleid", "ok"} {
				re := regexp.MustCompile(`(?m)\b` + tag + `:\s*(?:[\w-]+,\s*)*` + regexp.QuoteMeta(r.ID) + `(?:[\s,]|$)`)
				if !re.MatchString(text.String()) {
					t.Errorf("%s: no sibling test file holds a %q comment for %s", f.path, tag+": "+r.ID, r.ID)
				}
			}
		}
	}
}

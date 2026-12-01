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
	"csharp-code-injection",
	"csharp-command-injection",
	"csharp-cookie-missing-httponly",
	"csharp-cookie-missing-secure",
	"csharp-cors-credentials-any-origin",
	"csharp-developer-exception-page",
	"csharp-directory-browsing-enabled",
	"csharp-identity-lockout-disabled",
	"csharp-insecure-deserialization",
	"csharp-jwt-lifetime-validation-disabled",
	"csharp-jwt-signature-validation-disabled",
	"csharp-ldap-injection",
	"csharp-newtonsoft-typenamehandling",
	"csharp-open-redirect",
	"csharp-path-traversal",
	"csharp-regex-injection",
	"csharp-sql-injection",
	"csharp-ssrf",
	"csharp-tls-certificate-validation-disabled",
	"csharp-weak-cipher",
	"csharp-weak-password-hash",
	"csharp-weak-random-secret",
	"csharp-weak-rsa-key",
	"csharp-xml-dtd-processing-enabled",
	"csharp-xpath-injection",
	"csharp-xss-raw-html",
	"csharp-xxe-xml-resolver",
	"go-archive-zip-slip",
	"go-cookie-missing-httponly",
	"go-cookie-missing-secure",
	"go-cors-credentials-any-origin",
	"go-exec-command-injection",
	"go-exec-command-shell",
	"go-http-server-no-timeout",
	"go-jwt-hardcoded-key",
	"go-jwt-none-algorithm",
	"go-math-rand-secret",
	"go-open-redirect",
	"go-path-traversal",
	"go-pprof-exposed",
	"go-sql-injection",
	"go-ssh-insecure-host-key",
	"go-ssrf",
	"go-template-injection",
	"go-template-trusted-type-tainted",
	"go-text-template-http-response",
	"go-tls-insecure-skip-verify",
	"go-tls-weak-config",
	"go-weak-cipher",
	"go-weak-password-hash",
	"go-weak-rsa-key",
	"go-websocket-any-origin",
	"go-xss-response-writer",
	"java-command-injection",
	"java-cookie-missing-secure-httponly",
	"java-cors-origin-reflection",
	"java-crypto-insecure-mode",
	"java-crypto-static-iv",
	"java-crypto-weak-cipher",
	"java-crypto-weak-key-size",
	"java-expression-injection",
	"java-insecure-random",
	"java-jackson-unsafe-default-typing",
	"java-jwt-hardcoded-secret",
	"java-jwt-signature-not-verified",
	"java-ldap-anonymous-bind",
	"java-ldap-injection",
	"java-ldap-returning-objects",
	"java-mongodb-injection",
	"java-open-redirect",
	"java-path-traversal",
	"java-reflected-xss",
	"java-runtime-exec-concat",
	"java-spring-actuator-exposed",
	"java-spring-csrf-disabled",
	"java-sql-injection",
	"java-ssrf",
	"java-tls-hostname-verification-disabled",
	"java-tls-trust-all-certificates",
	"java-unsafe-deserialization",
	"java-unsafe-reflection",
	"java-weak-password-hash",
	"java-weak-tls-protocol",
	"java-world-writable-file",
	"java-xpath-injection",
	"java-xxe-unsafe-parser",
	"java-zip-slip",
	"javascript-angular-bypass-sanitizer",
	"javascript-aws-cdk-s3-public-access",
	"javascript-browser-open-redirect",
	"javascript-child-process-exec-concat",
	"javascript-cookie-insecure-flags",
	"javascript-cors-permissive-origin",
	"javascript-eval",
	"javascript-express-reflected-xss",
	"javascript-hardcoded-secret",
	"javascript-headless-browser-injection",
	"javascript-innerhtml-assignment",
	"javascript-insecure-deserialization",
	"javascript-insecure-randomness",
	"javascript-jwt-decode-without-verify",
	"javascript-jwt-verification-disabled",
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
	"javascript-require-injection",
	"javascript-sql-injection",
	"javascript-ssrf",
	"javascript-template-autoescape-disabled",
	"javascript-template-injection",
	"javascript-tls-verification-disabled",
	"javascript-weak-cipher",
	"javascript-weak-password-hash",
	"javascript-xxe-libxml-noent",
	"kotlin-command-injection",
	"kotlin-cookie-missing-secure-httponly",
	"kotlin-crypto-insecure-mode",
	"kotlin-crypto-weak-cipher",
	"kotlin-crypto-weak-key-size",
	"kotlin-gradle-hardcoded-credentials",
	"kotlin-ldap-anonymous-bind",
	"kotlin-open-redirect",
	"kotlin-path-traversal",
	"kotlin-runtime-exec-concat",
	"kotlin-spring-csrf-disabled",
	"kotlin-sql-injection",
	"kotlin-ssrf",
	"kotlin-tls-hostname-verification-disabled",
	"kotlin-tls-trust-all-certificates",
	"kotlin-unsafe-deserialization",
	"php-base-convert-random-token",
	"php-eval-non-literal",
	"php-insecure-random-token",
	"php-laravel-mass-assignment",
	"php-laravel-open-redirect",
	"php-laravel-sql-injection",
	"php-laravel-unique-rule-ignore-injection",
	"php-loose-hash-comparison",
	"php-openssl-static-iv",
	"php-phpinfo-exposure",
	"php-regex-eval-modifier",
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
	"php-tls-verification-disabled",
	"php-unserialize-unrestricted",
	"php-weak-cipher",
	"php-weak-password-hash",
	"php-xxe-entity-substitution",
	"python-cipher-ecb-mode",
	"python-cleartext-transport",
	"python-cookie-security-disabled",
	"python-cors-wildcard-with-credentials",
	"python-crypto-static-iv",
	"python-csrf-protection-disabled",
	"python-django-mass-assignment",
	"python-django-sql-injection",
	"python-django-xss",
	"python-eval",
	"python-exec",
	"python-file-permissions-world-writable",
	"python-flask-debug-true",
	"python-flask-xss",
	"python-format-string-injection",
	"python-hardcoded-framework-secret-key",
	"python-insecure-cipher-algorithm",
	"python-insecure-random-token",
	"python-jwt-decode-without-verification",
	"python-jwt-hardcoded-secret",
	"python-jwt-none-algorithm",
	"python-ldap-injection",
	"python-logging-sensitive-data",
	"python-open-redirect",
	"python-os-command-injection",
	"python-paramiko-auto-add-host-key",
	"python-path-traversal",
	"python-pickle-loads",
	"python-regex-injection",
	"python-sql-string-format",
	"python-sqlalchemy-text-injection",
	"python-ssrf",
	"python-subprocess-shell-true",
	"python-tarfile-unsafe-extraction",
	"python-tempfile-mktemp",
	"python-template-autoescape-disabled",
	"python-template-injection",
	"python-tls-verification-disabled",
	"python-unsafe-reflection",
	"python-weak-crypto-key-size",
	"python-weak-hash-algorithm",
	"python-weak-password-hash",
	"python-weak-tls-version",
	"python-xml-external-entities",
	"python-xpath-injection",
	"python-yaml-unsafe-load",
	"ruby-code-injection",
	"ruby-command-injection",
	"ruby-jwt-hardcoded-secret",
	"ruby-jwt-unverified-decode",
	"ruby-path-traversal",
	"ruby-rails-cookie-serializer-marshal",
	"ruby-rails-csrf-protection-disabled",
	"ruby-rails-hardcoded-http-basic-auth",
	"ruby-rails-insecure-cookie",
	"ruby-rails-json-html-escape-disabled",
	"ruby-rails-mass-assignment",
	"ruby-rails-open-redirect",
	"ruby-rails-render-path-injection",
	"ruby-rails-sql-injection",
	"ruby-rails-template-injection",
	"ruby-rails-xss",
	"ruby-regex-injection",
	"ruby-rsa-weak-key-size",
	"ruby-ssl-verify-disabled",
	"ruby-ssrf",
	"ruby-unsafe-deserialization",
	"ruby-unsafe-reflection",
	"ruby-weak-cipher",
	"ruby-weak-password-hash",
	"ruby-xml-external-entities",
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

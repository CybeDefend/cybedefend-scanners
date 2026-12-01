# Opengrep rules

The rules the `opengrep` image bundles at `/opt/cybedefend-scanners/rules/opengrep`.
Every rule here is CybeDefend's own, written from the CWE it names, under
Apache-2.0 (`metadata.license`); no third-party rule set is copied in.

245 rules, for Python, JavaScript and TypeScript, Java, Kotlin, Go, C#, PHP and Ruby.

Rules that report a value from a request reaching a dangerous call run in
Opengrep's taint mode: the finding needs a flow from a real request input of
the framework (query, body, headers, cookies, path parameters) to the sink,
and the usual validation, escaping and allowlist checks stop that flow. The
other rules report an API or a setting that is unsafe whatever the input. A
`security-severity` of 7 or more blocks under the default policy, so those
rules favour precision: each was run on real open-source applications and its
false positives became `ok:` cases in its test file. The taint analysis stays
within one function; a flow through another function is not reported.

### Python (46)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `python-eval` | CWE-95 | 9.8 | taint |
| `python-exec` | CWE-95 | 9.8 | taint |
| `python-os-command-injection` | CWE-78 | 9.8 | taint |
| `python-pickle-loads` | CWE-502 | 9.8 | taint |
| `python-subprocess-shell-true` | CWE-78 | 9.8 | taint |
| `python-template-injection` | CWE-1336 | 9.0 | taint |
| `python-django-sql-injection` | CWE-89 | 8.8 | taint |
| `python-sql-string-format` | CWE-89 | 8.8 | taint |
| `python-sqlalchemy-text-injection` | CWE-89 | 8.8 | taint |
| `python-jwt-none-algorithm` | CWE-347, CWE-327 | 8.1 | pattern |
| `python-django-mass-assignment` | CWE-915 | 7.5 | taint |
| `python-hardcoded-framework-secret-key` | CWE-798, CWE-321 | 7.5 | pattern |
| `python-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `python-ldap-injection` | CWE-90 | 7.5 | taint |
| `python-path-traversal` | CWE-22 | 7.5 | taint |
| `python-ssrf` | CWE-918 | 7.5 | taint |
| `python-xpath-injection` | CWE-643 | 7.5 | taint |
| `python-yaml-unsafe-load` | CWE-502 | 7.5 | pattern |
| `python-cors-wildcard-with-credentials` | CWE-942, CWE-346 | 7.1 | pattern |
| `python-format-string-injection` | CWE-134 | 6.5 | taint |
| `python-jwt-decode-without-verification` | CWE-347 | 6.5 | pattern |
| `python-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `python-weak-password-hash` | CWE-916, CWE-759 | 6.5 | pattern |
| `python-xml-external-entities` | CWE-611, CWE-776 | 6.5 | pattern |
| `python-django-xss` | CWE-79 | 6.1 | taint |
| `python-flask-xss` | CWE-79 | 6.1 | taint |
| `python-open-redirect` | CWE-601 | 6.1 | taint |
| `python-cipher-ecb-mode` | CWE-327 | 5.9 | pattern |
| `python-crypto-static-iv` | CWE-329, CWE-323 | 5.9 | pattern |
| `python-insecure-cipher-algorithm` | CWE-327 | 5.9 | pattern |
| `python-insecure-random-token` | CWE-338, CWE-330 | 5.9 | pattern |
| `python-paramiko-auto-add-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `python-tls-verification-disabled` | CWE-295 | 5.9 | pattern |
| `python-weak-crypto-key-size` | CWE-326 | 5.9 | pattern |
| `python-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `python-tarfile-unsafe-extraction` | CWE-22 | 5.5 | pattern |
| `python-template-autoescape-disabled` | CWE-79, CWE-116 | 5.4 | pattern |
| `python-file-permissions-world-writable` | CWE-732, CWE-276 | 5.3 | pattern |
| `python-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `python-tempfile-mktemp` | CWE-377 | 5.3 | pattern |
| `python-flask-debug-true` | CWE-489, CWE-215 | 5.0 | pattern |
| `python-cleartext-transport` | CWE-319, CWE-523 | 4.8 | pattern |
| `python-cookie-security-disabled` | CWE-614, CWE-1004 | 4.3 | pattern |
| `python-csrf-protection-disabled` | CWE-352 | 4.3 | pattern |
| `python-logging-sensitive-data` | CWE-532 | 4.3 | pattern |
| `python-weak-hash-algorithm` | CWE-328, CWE-327 | 3.7 | pattern |

### JavaScript and TypeScript (34)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `javascript-child-process-exec-concat` | CWE-78 | 9.8 | taint |
| `javascript-eval` | CWE-95 | 9.8 | taint |
| `javascript-insecure-deserialization` | CWE-502 | 9.8 | pattern |
| `javascript-node-vm-code-injection` | CWE-94 | 9.8 | taint |
| `javascript-sql-injection` | CWE-89 | 9.8 | taint |
| `javascript-template-injection` | CWE-1336 | 9.8 | taint |
| `javascript-jwt-verification-disabled` | CWE-347 | 8.1 | pattern |
| `javascript-mongodb-where-injection` | CWE-943 | 8.1 | taint |
| `javascript-require-injection` | CWE-706, CWE-95 | 8.1 | taint |
| `javascript-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `javascript-headless-browser-injection` | CWE-918 | 7.5 | taint |
| `javascript-path-traversal` | CWE-22 | 7.5 | taint |
| `javascript-regex-injection` | CWE-1333, CWE-625 | 7.5 | taint |
| `javascript-ssrf` | CWE-918 | 7.5 | taint |
| `javascript-xxe-libxml-noent` | CWE-611 | 7.5 | pattern |
| `javascript-prototype-pollution` | CWE-1321, CWE-915 | 7.3 | taint |
| `javascript-cors-permissive-origin` | CWE-942, CWE-346 | 6.5 | pattern |
| `javascript-jwt-decode-without-verify` | CWE-345, CWE-347 | 6.5 | taint |
| `javascript-mongodb-operator-injection` | CWE-943 | 6.5 | taint |
| `javascript-browser-open-redirect` | CWE-601 | 6.1 | taint |
| `javascript-express-reflected-xss` | CWE-79 | 6.1 | taint |
| `javascript-innerhtml-assignment` | CWE-79 | 6.1 | taint |
| `javascript-open-redirect` | CWE-601 | 6.1 | taint |
| `javascript-react-xss` | CWE-79 | 6.1 | taint |
| `javascript-template-autoescape-disabled` | CWE-79, CWE-116 | 6.1 | pattern |
| `javascript-tls-verification-disabled` | CWE-295 | 5.9 | pattern |
| `javascript-weak-cipher` | CWE-327 | 5.9 | pattern |
| `javascript-weak-password-hash` | CWE-916 | 5.9 | pattern |
| `javascript-angular-bypass-sanitizer` | CWE-79 | 5.4 | pattern |
| `javascript-aws-cdk-s3-public-access` | CWE-284 | 5.3 | pattern |
| `javascript-insecure-randomness` | CWE-338 | 5.3 | pattern |
| `javascript-cookie-insecure-flags` | CWE-1004, CWE-614 | 4.3 | pattern |
| `javascript-postmessage-origin-check` | CWE-345 | 4.3 | pattern |
| `javascript-postmessage-wildcard-origin` | CWE-201 | 3.7 | pattern |

### Java (34)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `java-command-injection` | CWE-78 | 9.8 | taint |
| `java-expression-injection` | CWE-94, CWE-917 | 9.8 | taint |
| `java-sql-injection` | CWE-89 | 9.8 | taint |
| `java-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `java-ssrf` | CWE-918 | 8.6 | taint |
| `java-jwt-signature-not-verified` | CWE-347 | 8.1 | pattern |
| `java-ldap-injection` | CWE-90 | 8.1 | taint |
| `java-mongodb-injection` | CWE-943 | 8.1 | taint |
| `java-runtime-exec-concat` | CWE-78 | 8.1 | pattern |
| `java-jwt-hardcoded-secret` | CWE-798 | 7.5 | pattern |
| `java-path-traversal` | CWE-22 | 7.5 | taint |
| `java-weak-password-hash` | CWE-916, CWE-327 | 7.5 | pattern |
| `java-xpath-injection` | CWE-643 | 7.5 | taint |
| `java-zip-slip` | CWE-22 | 7.5 | taint |
| `java-tls-hostname-verification-disabled` | CWE-297 | 7.4 | pattern |
| `java-tls-trust-all-certificates` | CWE-295 | 7.4 | pattern |
| `java-cors-origin-reflection` | CWE-942, CWE-346 | 6.5 | taint |
| `java-jackson-unsafe-default-typing` | CWE-502 | 6.5 | pattern |
| `java-ldap-returning-objects` | CWE-502 | 6.5 | pattern |
| `java-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `java-open-redirect` | CWE-601 | 6.1 | taint |
| `java-reflected-xss` | CWE-79 | 6.1 | taint |
| `java-crypto-weak-cipher` | CWE-327 | 5.9 | pattern |
| `java-xxe-unsafe-parser` | CWE-611 | 5.9 | pattern |
| `java-world-writable-file` | CWE-732 | 5.5 | pattern |
| `java-spring-csrf-disabled` | CWE-352 | 5.4 | pattern |
| `java-crypto-insecure-mode` | CWE-327, CWE-780 | 5.3 | pattern |
| `java-crypto-static-iv` | CWE-329, CWE-1204 | 5.3 | pattern |
| `java-crypto-weak-key-size` | CWE-326 | 5.3 | pattern |
| `java-insecure-random` | CWE-330, CWE-338 | 5.3 | pattern |
| `java-spring-actuator-exposed` | CWE-200 | 5.3 | pattern |
| `java-ldap-anonymous-bind` | CWE-287 | 4.8 | pattern |
| `java-cookie-missing-secure-httponly` | CWE-614, CWE-1004 | 4.3 | pattern |
| `java-weak-tls-protocol` | CWE-327 | 3.7 | pattern |

### Kotlin (16)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `kotlin-command-injection` | CWE-78 | 9.8 | taint |
| `kotlin-sql-injection` | CWE-89 | 9.8 | taint |
| `kotlin-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `kotlin-ssrf` | CWE-918 | 8.6 | taint |
| `kotlin-runtime-exec-concat` | CWE-78 | 8.1 | pattern |
| `kotlin-gradle-hardcoded-credentials` | CWE-798 | 7.5 | pattern |
| `kotlin-path-traversal` | CWE-22 | 7.5 | taint |
| `kotlin-tls-hostname-verification-disabled` | CWE-297 | 7.4 | pattern |
| `kotlin-tls-trust-all-certificates` | CWE-295 | 7.4 | pattern |
| `kotlin-open-redirect` | CWE-601 | 6.1 | taint |
| `kotlin-crypto-weak-cipher` | CWE-327 | 5.9 | pattern |
| `kotlin-spring-csrf-disabled` | CWE-352 | 5.4 | pattern |
| `kotlin-crypto-insecure-mode` | CWE-327, CWE-780 | 5.3 | pattern |
| `kotlin-crypto-weak-key-size` | CWE-326 | 5.3 | pattern |
| `kotlin-ldap-anonymous-bind` | CWE-287 | 4.8 | pattern |
| `kotlin-cookie-missing-secure-httponly` | CWE-614, CWE-1004 | 4.3 | pattern |

### Go (26)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `go-exec-command-injection` | CWE-78 | 9.8 | taint |
| `go-exec-command-shell` | CWE-78 | 9.8 | pattern |
| `go-sql-injection` | CWE-89 | 8.8 | taint |
| `go-jwt-none-algorithm` | CWE-347, CWE-327 | 8.1 | pattern |
| `go-archive-zip-slip` | CWE-22 | 7.5 | taint |
| `go-jwt-hardcoded-key` | CWE-798 | 7.5 | pattern |
| `go-path-traversal` | CWE-22 | 7.5 | taint |
| `go-ssrf` | CWE-918 | 7.5 | taint |
| `go-tls-insecure-skip-verify` | CWE-295 | 7.4 | pattern |
| `go-cors-credentials-any-origin` | CWE-942 | 7.1 | pattern |
| `go-template-injection` | CWE-1336 | 6.5 | taint |
| `go-websocket-any-origin` | CWE-1385 | 6.5 | pattern |
| `go-open-redirect` | CWE-601 | 6.1 | taint |
| `go-template-trusted-type-tainted` | CWE-79 | 6.1 | taint |
| `go-xss-response-writer` | CWE-79 | 6.1 | taint |
| `go-ssh-insecure-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `go-tls-weak-config` | CWE-327 | 5.9 | pattern |
| `go-weak-cipher` | CWE-327 | 5.9 | pattern |
| `go-weak-password-hash` | CWE-916, CWE-327 | 5.9 | pattern |
| `go-weak-rsa-key` | CWE-326 | 5.9 | pattern |
| `go-text-template-http-response` | CWE-79 | 5.4 | pattern |
| `go-math-rand-secret` | CWE-338 | 5.3 | pattern |
| `go-pprof-exposed` | CWE-489, CWE-200 | 5.3 | pattern |
| `go-cookie-missing-secure` | CWE-614 | 4.3 | pattern |
| `go-http-server-no-timeout` | CWE-400 | 3.7 | pattern |
| `go-cookie-missing-httponly` | CWE-1004 | 3.1 | pattern |

### C# (27)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `csharp-code-injection` | CWE-94 | 9.8 | taint |
| `csharp-command-injection` | CWE-78, CWE-88 | 9.8 | taint |
| `csharp-jwt-signature-validation-disabled` | CWE-347 | 9.1 | pattern |
| `csharp-sql-injection` | CWE-89 | 8.8 | taint |
| `csharp-insecure-deserialization` | CWE-502 | 8.1 | pattern |
| `csharp-newtonsoft-typenamehandling` | CWE-502 | 8.1 | pattern |
| `csharp-ldap-injection` | CWE-90 | 7.5 | taint |
| `csharp-path-traversal` | CWE-22 | 7.5 | taint |
| `csharp-ssrf` | CWE-918 | 7.5 | taint |
| `csharp-xpath-injection` | CWE-643 | 7.5 | taint |
| `csharp-xxe-xml-resolver` | CWE-611 | 7.5 | pattern |
| `csharp-tls-certificate-validation-disabled` | CWE-295 | 7.4 | pattern |
| `csharp-cors-credentials-any-origin` | CWE-942 | 7.1 | pattern |
| `csharp-open-redirect` | CWE-601 | 6.1 | taint |
| `csharp-xss-raw-html` | CWE-79 | 6.1 | taint |
| `csharp-weak-cipher` | CWE-327 | 5.9 | pattern |
| `csharp-weak-password-hash` | CWE-916, CWE-327 | 5.9 | pattern |
| `csharp-weak-rsa-key` | CWE-326 | 5.9 | pattern |
| `csharp-jwt-lifetime-validation-disabled` | CWE-613 | 5.4 | pattern |
| `csharp-developer-exception-page` | CWE-209 | 5.3 | pattern |
| `csharp-identity-lockout-disabled` | CWE-307 | 5.3 | pattern |
| `csharp-regex-injection` | CWE-1333 | 5.3 | taint |
| `csharp-weak-random-secret` | CWE-338 | 5.3 | pattern |
| `csharp-xml-dtd-processing-enabled` | CWE-776, CWE-611 | 5.3 | pattern |
| `csharp-cookie-missing-secure` | CWE-614 | 4.3 | pattern |
| `csharp-directory-browsing-enabled` | CWE-548 | 3.7 | pattern |
| `csharp-cookie-missing-httponly` | CWE-1004 | 3.1 | pattern |

### PHP (37)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `php-eval-non-literal` | CWE-95 | 9.8 | pattern |
| `php-tainted-command-injection` | CWE-78 | 9.8 | taint |
| `php-tainted-file-inclusion` | CWE-98, CWE-22 | 9.8 | taint |
| `php-tainted-template-injection` | CWE-1336, CWE-94 | 9.0 | taint |
| `php-laravel-sql-injection` | CWE-89 | 8.8 | taint |
| `php-symfony-doctrine-sql-injection` | CWE-89 | 8.8 | taint |
| `php-tainted-code-injection` | CWE-94, CWE-470 | 8.8 | taint |
| `php-tainted-sql-injection` | CWE-89 | 8.8 | taint |
| `php-regex-eval-modifier` | CWE-95 | 8.1 | pattern |
| `php-tainted-mail-additional-parameters` | CWE-88, CWE-78 | 8.1 | taint |
| `php-tainted-unserialize` | CWE-502 | 8.1 | taint |
| `php-tainted-ldap-injection` | CWE-90 | 7.5 | taint |
| `php-tainted-path-traversal` | CWE-22 | 7.5 | taint |
| `php-tainted-ssrf` | CWE-918 | 7.5 | taint |
| `php-tainted-xpath-injection` | CWE-643 | 7.5 | taint |
| `php-laravel-unique-rule-ignore-injection` | CWE-89 | 7.3 | taint |
| `php-tainted-variable-extraction` | CWE-621, CWE-473 | 6.5 | taint |
| `php-weak-password-hash` | CWE-916, CWE-327 | 6.5 | pattern |
| `php-xxe-entity-substitution` | CWE-611 | 6.5 | pattern |
| `php-tainted-xss` | CWE-79 | 6.1 | taint |
| `php-loose-hash-comparison` | CWE-697, CWE-1254 | 5.9 | pattern |
| `php-openssl-static-iv` | CWE-1204, CWE-329 | 5.9 | pattern |
| `php-tls-verification-disabled` | CWE-295 | 5.9 | pattern |
| `php-weak-cipher` | CWE-327 | 5.9 | pattern |
| `php-unserialize-unrestricted` | CWE-502 | 5.6 | pattern |
| `php-laravel-mass-assignment` | CWE-915 | 5.4 | pattern |
| `php-laravel-open-redirect` | CWE-601 | 5.4 | taint |
| `php-symfony-open-redirect` | CWE-601 | 5.4 | taint |
| `php-tainted-cors-origin` | CWE-942, CWE-346 | 5.4 | taint |
| `php-tainted-mail-header-injection` | CWE-93 | 5.4 | taint |
| `php-tainted-open-redirect` | CWE-601 | 5.4 | taint |
| `php-tainted-session-key` | CWE-501, CWE-284 | 5.4 | taint |
| `php-insecure-random-token` | CWE-338, CWE-331 | 5.3 | pattern |
| `php-tainted-regex-injection` | CWE-625, CWE-1333 | 5.3 | taint |
| `php-symfony-csrf-protection-disabled` | CWE-352 | 4.3 | pattern |
| `php-base-convert-random-token` | CWE-190, CWE-331 | 3.7 | pattern |
| `php-phpinfo-exposure` | CWE-200 | 3.7 | pattern |

### Ruby (25)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `ruby-code-injection` | CWE-95 | 9.8 | taint |
| `ruby-command-injection` | CWE-78 | 9.8 | taint |
| `ruby-rails-template-injection` | CWE-1336, CWE-94 | 9.8 | taint |
| `ruby-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `ruby-rails-sql-injection` | CWE-89 | 8.8 | taint |
| `ruby-unsafe-reflection` | CWE-470 | 8.1 | taint |
| `ruby-jwt-hardcoded-secret` | CWE-798 | 7.5 | pattern |
| `ruby-path-traversal` | CWE-22 | 7.5 | taint |
| `ruby-rails-hardcoded-http-basic-auth` | CWE-798 | 7.5 | pattern |
| `ruby-rails-render-path-injection` | CWE-22, CWE-73 | 7.5 | taint |
| `ruby-ssrf` | CWE-918 | 7.5 | taint |
| `ruby-jwt-unverified-decode` | CWE-347 | 6.5 | pattern |
| `ruby-rails-mass-assignment` | CWE-915 | 6.5 | taint |
| `ruby-xml-external-entities` | CWE-611 | 6.5 | pattern |
| `ruby-rails-open-redirect` | CWE-601 | 6.1 | taint |
| `ruby-rails-xss` | CWE-79 | 6.1 | taint |
| `ruby-rails-cookie-serializer-marshal` | CWE-502 | 5.9 | pattern |
| `ruby-ssl-verify-disabled` | CWE-295 | 5.9 | pattern |
| `ruby-weak-password-hash` | CWE-916 | 5.9 | pattern |
| `ruby-regex-injection` | CWE-1333 | 5.3 | taint |
| `ruby-rsa-weak-key-size` | CWE-326 | 5.3 | pattern |
| `ruby-weak-cipher` | CWE-327 | 5.3 | pattern |
| `ruby-rails-csrf-protection-disabled` | CWE-352 | 4.3 | pattern |
| `ruby-rails-insecure-cookie` | CWE-1004, CWE-614 | 4.3 | pattern |
| `ruby-rails-json-html-escape-disabled` | CWE-79 | 4.3 | pattern |

## Layout

Each rule is one file, `<id>.yaml`, next to its annotated test file `<id>.<ext>`:
a `ruleid: <id>` comment marks the line below it as a finding the rule must
report, an `ok: <id>` comment a line it must not. The test files are
deliberately vulnerable code: never run them.

Every rule carries `metadata.cwe`, `metadata.security-severity` (a quoted
number, which Opengrep copies into the SARIF rule's `properties`, where the
server reads the severity) and `metadata.license: Apache-2.0`.

## Testing

`go test ./internal/rules/` checks the metadata, the list of ids and the test
files. Opengrep's own rule tests run in the image (integration suite):

```
opengrep scan --test rules/opengrep
```

# Opengrep rules

The rules the `opengrep` image bundles at `/opt/cybedefend-scanners/rules/opengrep`.
Every rule here is CybeDefend's own, written from the CWE it names, under
Apache-2.0 (`metadata.license`); no third-party rule set is copied in.

602 rules, for Python, JavaScript and TypeScript, Java, Kotlin, Scala, Go, Rust, C#, PHP, Ruby,
C and C++, Swift and Elixir.

Rules that report a value from a request reaching a dangerous call run in
Opengrep's taint mode: the finding needs a flow from a real request input of
the framework (query, body, headers, cookies, path parameters) to the sink,
and the usual validation, escaping and allowlist checks stop that flow. The
other rules report an API or a setting that is unsafe whatever the input. A
`security-severity` of 7 or more blocks under the default policy, so those
rules favour precision: each was run on real open-source applications and its
false positives became `ok:` cases in its test file. The taint analysis stays
within one function; a flow through another function is not reported.

ERB, EEx and HEEx templates are not parsed as Ruby or Elixir, so the three
template rules (`ruby-rails-erb-*`, `elixir-phoenix-heex-raw-output`) read the
template as text. What the rules do not see is listed under [Limits](#limits),
and how they were measured under [How the rules were tested](#how-the-rules-were-tested).

Go and Rust have no regular expression denial of service (ReDoS) rule: their
standard regular expression engines run in linear time, so a crafted input
cannot make a match backtrack.

### Python (71)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `python-eval` | CWE-95 | 9.8 | taint |
| `python-exec` | CWE-95 | 9.8 | taint |
| `python-os-command-injection` | CWE-78 | 9.8 | taint |
| `python-pickle-loads` | CWE-502 | 9.8 | taint |
| `python-subprocess-shell-true` | CWE-78 | 9.8 | taint |
| `python-mcp-tool-code-injection` | CWE-95, CWE-94 | 9.0 | taint |
| `python-mcp-tool-command-injection` | CWE-78 | 9.0 | taint |
| `python-template-injection` | CWE-1336 | 9.0 | taint |
| `python-django-sql-injection` | CWE-89 | 8.8 | taint |
| `python-mcp-tool-sql-injection` | CWE-89 | 8.8 | taint |
| `python-sql-string-format` | CWE-89 | 8.8 | taint |
| `python-sqlalchemy-text-injection` | CWE-89 | 8.8 | taint |
| `python-jwt-none-algorithm` | CWE-347, CWE-327 | 8.1 | pattern |
| `python-llm-output-code-injection` | CWE-94, CWE-78, CWE-1426 | 8.1 | taint |
| `python-mongodb-injection` | CWE-943 | 8.1 | taint |
| `python-crypto-gcm-nonce-reuse` | CWE-323, CWE-329 | 7.5 | pattern |
| `python-django-mass-assignment` | CWE-915 | 7.5 | taint |
| `python-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `python-hardcoded-framework-secret-key` | CWE-798, CWE-321 | 7.5 | pattern |
| `python-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `python-ldap-injection` | CWE-90 | 7.5 | taint |
| `python-mcp-tool-path-traversal` | CWE-22 | 7.5 | taint |
| `python-mcp-tool-ssrf` | CWE-918 | 7.5 | taint |
| `python-path-traversal` | CWE-22 | 7.5 | taint |
| `python-ssrf` | CWE-918 | 7.5 | taint |
| `python-xpath-injection` | CWE-643 | 7.5 | taint |
| `python-yaml-unsafe-load` | CWE-502 | 7.5 | pattern |
| `python-cors-wildcard-with-credentials` | CWE-942, CWE-346 | 7.1 | pattern |
| `python-untrusted-model-deserialization` | CWE-502, CWE-494 | 6.8 | taint |
| `python-format-string-injection` | CWE-134 | 6.5 | taint |
| `python-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `python-jwt-decode-without-verification` | CWE-347 | 6.5 | pattern |
| `python-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `python-weak-password-hash` | CWE-916, CWE-759 | 6.5 | pattern |
| `python-xml-external-entities` | CWE-611, CWE-776 | 6.5 | pattern |
| `python-zip-slip` | CWE-22, CWE-23 | 6.5 | taint |
| `python-llm-output-sql-injection` | CWE-89, CWE-1426 | 6.4 | taint |
| `python-huggingface-trust-remote-code` | CWE-494, CWE-829 | 6.3 | pattern |
| `python-django-xss` | CWE-79 | 6.1 | taint |
| `python-flask-xss` | CWE-79 | 6.1 | taint |
| `python-llm-prompt-injection-system-message` | CWE-1427 | 6.1 | taint |
| `python-open-redirect` | CWE-601 | 6.1 | taint |
| `python-xss-html-response` | CWE-79 | 6.1 | taint |
| `python-langchain-dangerous-tools` | CWE-94, CWE-1426 | 6.0 | pattern |
| `python-cipher-ecb-mode` | CWE-327 | 5.9 | pattern |
| `python-crypto-static-iv` | CWE-329, CWE-323 | 5.9 | pattern |
| `python-insecure-cipher-algorithm` | CWE-327 | 5.9 | pattern |
| `python-insecure-random-token` | CWE-338, CWE-330 | 5.9 | pattern |
| `python-paramiko-auto-add-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `python-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `python-tls-verification-disabled` | CWE-295 | 5.9 | pattern |
| `python-weak-crypto-key-size` | CWE-326 | 5.9 | pattern |
| `python-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `python-tarfile-unsafe-extraction` | CWE-22 | 5.5 | pattern |
| `python-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `python-template-autoescape-disabled` | CWE-79, CWE-116 | 5.4 | pattern |
| `python-crypto-gcm-short-tag` | CWE-326 | 5.3 | pattern |
| `python-django-insecure-settings` | CWE-489, CWE-20 | 5.3 | pattern |
| `python-file-permissions-world-writable` | CWE-732, CWE-276 | 5.3 | pattern |
| `python-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `python-tempfile-mktemp` | CWE-377 | 5.3 | pattern |
| `python-flask-debug-true` | CWE-489, CWE-215 | 5.0 | pattern |
| `python-torch-load-without-weights-only` | CWE-502 | 5.0 | pattern |
| `python-cleartext-transport` | CWE-319, CWE-523 | 4.8 | pattern |
| `python-yaml-full-loader` | CWE-502 | 4.5 | pattern |
| `python-cookie-security-disabled` | CWE-614, CWE-1004 | 4.3 | pattern |
| `python-csrf-protection-disabled` | CWE-352 | 4.3 | pattern |
| `python-logging-sensitive-data` | CWE-532 | 4.3 | pattern |
| `python-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `python-regex-redos` | CWE-1333 | 3.7 | pattern |
| `python-weak-hash-algorithm` | CWE-328, CWE-327 | 3.7 | pattern |

### JavaScript and TypeScript (61)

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
| `javascript-crypto-gcm-nonce-reuse` | CWE-323, CWE-329 | 7.5 | pattern |
| `javascript-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `javascript-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `javascript-headless-browser-injection` | CWE-918 | 7.5 | taint |
| `javascript-ldap-injection` | CWE-90 | 7.5 | taint |
| `javascript-llm-output-injection` | CWE-94, CWE-78, CWE-89 | 7.5 | taint |
| `javascript-mcp-tool-path-traversal` | CWE-22 | 7.5 | taint |
| `javascript-mcp-tool-ssrf` | CWE-918 | 7.5 | taint |
| `javascript-path-traversal` | CWE-22 | 7.5 | taint |
| `javascript-regex-injection` | CWE-1333, CWE-625 | 7.5 | taint |
| `javascript-ssrf` | CWE-918 | 7.5 | taint |
| `javascript-xpath-injection` | CWE-643 | 7.5 | taint |
| `javascript-xxe-libxml-noent` | CWE-611 | 7.5 | pattern |
| `javascript-zip-slip` | CWE-22 | 7.5 | taint |
| `javascript-prototype-pollution` | CWE-1321, CWE-915 | 7.3 | taint |
| `javascript-cors-permissive-origin` | CWE-942, CWE-346 | 6.5 | pattern |
| `javascript-electron-insecure-webpreferences` | CWE-1188, CWE-693 | 6.5 | pattern |
| `javascript-electron-open-external-untrusted` | CWE-610 | 6.5 | taint |
| `javascript-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `javascript-jwt-decode-without-verify` | CWE-345, CWE-347 | 6.5 | taint |
| `javascript-mongodb-operator-injection` | CWE-943 | 6.5 | taint |
| `javascript-browser-open-redirect` | CWE-601 | 6.1 | taint |
| `javascript-express-reflected-xss` | CWE-79 | 6.1 | taint |
| `javascript-innerhtml-assignment` | CWE-79 | 6.1 | taint |
| `javascript-llm-output-xss` | CWE-79 | 6.1 | taint |
| `javascript-llm-prompt-injection-system-message` | CWE-1427 | 6.1 | taint |
| `javascript-open-redirect` | CWE-601 | 6.1 | taint |
| `javascript-react-xss` | CWE-79 | 6.1 | taint |
| `javascript-template-autoescape-disabled` | CWE-79, CWE-116 | 6.1 | pattern |
| `javascript-crypto-static-iv` | CWE-329, CWE-323 | 5.9 | pattern |
| `javascript-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `javascript-tls-verification-disabled` | CWE-295 | 5.9 | pattern |
| `javascript-weak-cipher` | CWE-327 | 5.9 | pattern |
| `javascript-weak-crypto-key-size` | CWE-326 | 5.9 | pattern |
| `javascript-weak-password-hash` | CWE-916 | 5.9 | pattern |
| `javascript-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `javascript-angular-bypass-sanitizer` | CWE-79 | 5.4 | pattern |
| `javascript-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `javascript-aws-cdk-s3-public-access` | CWE-284 | 5.3 | pattern |
| `javascript-crypto-gcm-short-tag` | CWE-326 | 5.3 | pattern |
| `javascript-electron-permission-handler-allow-all` | CWE-276, CWE-862 | 5.3 | pattern |
| `javascript-insecure-randomness` | CWE-338 | 5.3 | pattern |
| `javascript-jwt-expiration-not-verified` | CWE-613 | 5.3 | pattern |
| `javascript-llm-hardcoded-api-key` | CWE-798, CWE-522 | 5.3 | pattern |
| `javascript-regex-redos` | CWE-1333 | 5.3 | pattern |
| `javascript-aws-s3-public-acl` | CWE-732 | 4.3 | pattern |
| `javascript-cleartext-websocket` | CWE-319 | 4.3 | pattern |
| `javascript-cookie-insecure-flags` | CWE-1004, CWE-614 | 4.3 | pattern |
| `javascript-postmessage-origin-check` | CWE-345 | 4.3 | pattern |
| `javascript-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `javascript-helmet-protection-disabled` | CWE-693, CWE-1021 | 3.7 | pattern |
| `javascript-postmessage-wildcard-origin` | CWE-201 | 3.7 | pattern |

### Java (65)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `java-command-injection` | CWE-78 | 9.8 | taint |
| `java-expression-injection` | CWE-94, CWE-917 | 9.8 | taint |
| `java-sql-injection` | CWE-89 | 9.8 | taint |
| `java-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `java-jndi-injection` | CWE-74, CWE-502 | 9.0 | taint |
| `java-mcp-tool-command-injection` | CWE-78 | 9.0 | taint |
| `java-template-injection` | CWE-1336, CWE-94 | 9.0 | taint |
| `java-mcp-tool-sql-injection` | CWE-89 | 8.8 | taint |
| `java-ssrf` | CWE-918 | 8.6 | taint |
| `java-jwt-signature-not-verified` | CWE-347 | 8.1 | pattern |
| `java-ldap-injection` | CWE-90 | 8.1 | taint |
| `java-mongodb-injection` | CWE-943 | 8.1 | taint |
| `java-xslt-injection` | CWE-94, CWE-611 | 8.1 | taint |
| `java-crypto-gcm-nonce-reuse` | CWE-323, CWE-329 | 7.5 | pattern |
| `java-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `java-jwt-hardcoded-secret` | CWE-798 | 7.5 | pattern |
| `java-mcp-tool-path-traversal` | CWE-22 | 7.5 | taint |
| `java-mcp-tool-ssrf` | CWE-918 | 7.5 | taint |
| `java-path-traversal` | CWE-22 | 7.5 | taint |
| `java-weak-password-hash` | CWE-916, CWE-327 | 7.5 | pattern |
| `java-xpath-injection` | CWE-643 | 7.5 | taint |
| `java-zip-slip` | CWE-22 | 7.5 | taint |
| `java-android-webview-ssl-error-proceed` | CWE-295 | 7.4 | pattern |
| `java-tls-hostname-verification-disabled` | CWE-297 | 7.4 | pattern |
| `java-tls-trust-all-certificates` | CWE-295 | 7.4 | pattern |
| `java-spring-cors-credentials-any-origin` | CWE-942, CWE-346 | 7.1 | pattern |
| `java-android-sqlite-injection` | CWE-89 | 6.5 | taint |
| `java-cors-origin-reflection` | CWE-942, CWE-346 | 6.5 | taint |
| `java-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `java-jackson-unsafe-default-typing` | CWE-502 | 6.5 | pattern |
| `java-ldap-returning-objects` | CWE-502 | 6.5 | pattern |
| `java-runtime-exec-concat` | CWE-78 | 6.5 | pattern |
| `java-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `java-android-pending-intent-implicit-mutable` | CWE-927 | 6.1 | pattern |
| `java-android-webview-file-access` | CWE-200, CWE-1188 | 6.1 | pattern |
| `java-android-webview-load-intent-url` | CWE-939, CWE-601 | 6.1 | taint |
| `java-open-redirect` | CWE-601 | 6.1 | taint |
| `java-reflected-xss` | CWE-79 | 6.1 | taint |
| `java-crypto-pbkdf2-low-iteration-count` | CWE-916 | 5.9 | pattern |
| `java-crypto-weak-cipher` | CWE-327 | 5.9 | pattern |
| `java-ssh-insecure-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `java-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `java-xxe-unsafe-parser` | CWE-611 | 5.9 | pattern |
| `java-android-world-readable-mode` | CWE-732 | 5.5 | pattern |
| `java-world-writable-file` | CWE-732 | 5.5 | pattern |
| `java-android-webview-javascript-interface` | CWE-749 | 5.4 | pattern |
| `java-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `java-http-response-splitting` | CWE-113 | 5.4 | taint |
| `java-spring-csrf-disabled` | CWE-352 | 5.4 | pattern |
| `java-crypto-gcm-short-tag` | CWE-326 | 5.3 | pattern |
| `java-crypto-insecure-mode` | CWE-327, CWE-780 | 5.3 | pattern |
| `java-crypto-static-iv` | CWE-329, CWE-1204 | 5.3 | pattern |
| `java-crypto-weak-key-size` | CWE-326 | 5.3 | pattern |
| `java-insecure-random` | CWE-330, CWE-338 | 5.3 | taint |
| `java-partial-path-traversal` | CWE-22 | 5.3 | pattern |
| `java-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `java-spring-actuator-exposed` | CWE-200 | 5.3 | pattern |
| `java-spring-actuator-permit-all` | CWE-200 | 5.3 | pattern |
| `java-ldap-anonymous-bind` | CWE-287 | 4.8 | pattern |
| `java-android-log-sensitive-data` | CWE-532 | 4.4 | pattern |
| `java-cookie-missing-secure-httponly` | CWE-614, CWE-1004 | 4.3 | pattern |
| `java-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `java-regex-redos` | CWE-1333 | 3.7 | pattern |
| `java-weak-hash` | CWE-328 | 3.7 | pattern |
| `java-weak-tls-protocol` | CWE-327 | 3.7 | pattern |

### Kotlin (65)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `kotlin-command-injection` | CWE-78 | 9.8 | taint |
| `kotlin-expression-injection` | CWE-94, CWE-917 | 9.8 | taint |
| `kotlin-sql-injection` | CWE-89 | 9.8 | taint |
| `kotlin-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `kotlin-jndi-injection` | CWE-74, CWE-502 | 9.0 | taint |
| `kotlin-mcp-tool-command-injection` | CWE-78 | 9.0 | taint |
| `kotlin-template-injection` | CWE-1336, CWE-94 | 9.0 | taint |
| `kotlin-mcp-tool-sql-injection` | CWE-89 | 8.8 | taint |
| `kotlin-ssrf` | CWE-918 | 8.6 | taint |
| `kotlin-jwt-signature-not-verified` | CWE-347 | 8.1 | pattern |
| `kotlin-ldap-injection` | CWE-90 | 8.1 | taint |
| `kotlin-mongodb-injection` | CWE-943 | 8.1 | taint |
| `kotlin-xslt-injection` | CWE-94, CWE-611 | 8.1 | taint |
| `kotlin-crypto-gcm-nonce-reuse` | CWE-323, CWE-329 | 7.5 | pattern |
| `kotlin-gradle-hardcoded-credentials` | CWE-798 | 7.5 | pattern |
| `kotlin-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `kotlin-jwt-hardcoded-secret` | CWE-798 | 7.5 | pattern |
| `kotlin-mcp-tool-path-traversal` | CWE-22 | 7.5 | taint |
| `kotlin-mcp-tool-ssrf` | CWE-918 | 7.5 | taint |
| `kotlin-path-traversal` | CWE-22 | 7.5 | taint |
| `kotlin-weak-password-hash` | CWE-916, CWE-327 | 7.5 | pattern |
| `kotlin-xpath-injection` | CWE-643 | 7.5 | taint |
| `kotlin-zip-slip` | CWE-22 | 7.5 | taint |
| `kotlin-android-webview-ssl-error-proceed` | CWE-295 | 7.4 | pattern |
| `kotlin-tls-hostname-verification-disabled` | CWE-297 | 7.4 | pattern |
| `kotlin-tls-trust-all-certificates` | CWE-295 | 7.4 | pattern |
| `kotlin-spring-cors-credentials-any-origin` | CWE-942, CWE-346 | 7.1 | pattern |
| `kotlin-android-sqlite-injection` | CWE-89 | 6.5 | taint |
| `kotlin-cors-origin-reflection` | CWE-942, CWE-346 | 6.5 | taint |
| `kotlin-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `kotlin-jackson-unsafe-default-typing` | CWE-502 | 6.5 | pattern |
| `kotlin-ldap-returning-objects` | CWE-502 | 6.5 | pattern |
| `kotlin-runtime-exec-concat` | CWE-78 | 6.5 | pattern |
| `kotlin-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `kotlin-android-pending-intent-implicit-mutable` | CWE-927 | 6.1 | pattern |
| `kotlin-android-webview-file-access` | CWE-200, CWE-1188 | 6.1 | pattern |
| `kotlin-android-webview-load-intent-url` | CWE-939, CWE-601 | 6.1 | taint |
| `kotlin-open-redirect` | CWE-601 | 6.1 | taint |
| `kotlin-reflected-xss` | CWE-79 | 6.1 | taint |
| `kotlin-crypto-pbkdf2-low-iteration-count` | CWE-916 | 5.9 | pattern |
| `kotlin-crypto-weak-cipher` | CWE-327 | 5.9 | pattern |
| `kotlin-ssh-insecure-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `kotlin-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `kotlin-xxe-unsafe-parser` | CWE-611 | 5.9 | pattern |
| `kotlin-android-world-readable-mode` | CWE-732 | 5.5 | pattern |
| `kotlin-world-writable-file` | CWE-732 | 5.5 | pattern |
| `kotlin-android-webview-javascript-interface` | CWE-749 | 5.4 | pattern |
| `kotlin-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `kotlin-http-response-splitting` | CWE-113 | 5.4 | taint |
| `kotlin-spring-csrf-disabled` | CWE-352 | 5.4 | pattern |
| `kotlin-crypto-gcm-short-tag` | CWE-326 | 5.3 | pattern |
| `kotlin-crypto-insecure-mode` | CWE-327, CWE-780 | 5.3 | pattern |
| `kotlin-crypto-static-iv` | CWE-329, CWE-1204 | 5.3 | pattern |
| `kotlin-crypto-weak-key-size` | CWE-326 | 5.3 | pattern |
| `kotlin-insecure-random` | CWE-330, CWE-338 | 5.3 | pattern |
| `kotlin-partial-path-traversal` | CWE-22 | 5.3 | pattern |
| `kotlin-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `kotlin-spring-actuator-permit-all` | CWE-200 | 5.3 | pattern |
| `kotlin-ldap-anonymous-bind` | CWE-287 | 4.8 | pattern |
| `kotlin-android-log-sensitive-data` | CWE-532 | 4.4 | pattern |
| `kotlin-cookie-missing-secure-httponly` | CWE-614, CWE-1004 | 4.3 | pattern |
| `kotlin-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `kotlin-regex-redos` | CWE-1333 | 3.7 | pattern |
| `kotlin-weak-hash` | CWE-328 | 3.7 | pattern |
| `kotlin-weak-tls-protocol` | CWE-327 | 3.7 | pattern |

### Scala (37)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `scala-code-injection` | CWE-94, CWE-95 | 9.8 | taint |
| `scala-command-injection` | CWE-78 | 9.8 | taint |
| `scala-sql-injection` | CWE-89 | 9.8 | taint |
| `scala-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `scala-template-injection` | CWE-1336, CWE-94 | 9.0 | taint |
| `scala-ldap-injection` | CWE-90 | 8.1 | taint |
| `scala-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `scala-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `scala-path-traversal` | CWE-22 | 7.5 | taint |
| `scala-ssrf` | CWE-918 | 7.5 | taint |
| `scala-weak-password-hash` | CWE-916, CWE-327 | 7.5 | pattern |
| `scala-xpath-injection` | CWE-643 | 7.5 | taint |
| `scala-zip-slip` | CWE-22 | 7.5 | taint |
| `scala-tls-hostname-verification-disabled` | CWE-297, CWE-295 | 7.4 | pattern |
| `scala-tls-trust-all-certificates` | CWE-295 | 7.4 | pattern |
| `scala-jackson-unsafe-default-typing` | CWE-502 | 6.5 | pattern |
| `scala-jwt-signature-not-verified` | CWE-347 | 6.5 | pattern |
| `scala-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `scala-open-redirect` | CWE-601 | 6.1 | taint |
| `scala-xss-raw-html` | CWE-79 | 6.1 | taint |
| `scala-crypto-weak-cipher` | CWE-327 | 5.9 | pattern |
| `scala-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `scala-xml-external-entities` | CWE-611, CWE-776 | 5.9 | pattern |
| `scala-world-writable-file` | CWE-732, CWE-276 | 5.5 | pattern |
| `scala-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `scala-play-csrf-protection-disabled` | CWE-352 | 5.4 | pattern |
| `scala-crypto-insecure-mode` | CWE-327, CWE-780 | 5.3 | pattern |
| `scala-crypto-static-iv` | CWE-329, CWE-1204 | 5.3 | pattern |
| `scala-crypto-weak-key-size` | CWE-326 | 5.3 | pattern |
| `scala-insecure-random` | CWE-330, CWE-338 | 5.3 | pattern |
| `scala-partial-path-traversal` | CWE-22 | 5.3 | pattern |
| `scala-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `scala-cookie-missing-secure-httponly` | CWE-614, CWE-1004 | 4.3 | pattern |
| `scala-play-insecure-session-cookie` | CWE-614, CWE-1004 | 4.3 | pattern |
| `scala-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `scala-regex-redos` | CWE-1333 | 3.7 | pattern |
| `scala-weak-tls-protocol` | CWE-326, CWE-327 | 3.7 | pattern |

### Go (44)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `go-exec-command-injection` | CWE-78 | 9.8 | taint |
| `go-exec-command-shell` | CWE-78 | 9.8 | pattern |
| `go-code-injection` | CWE-94 | 9.0 | taint |
| `go-mcp-tool-command-injection` | CWE-78 | 9.0 | taint |
| `go-mcp-tool-sql-injection` | CWE-89 | 8.8 | taint |
| `go-sql-injection` | CWE-89 | 8.8 | taint |
| `go-argument-injection` | CWE-88 | 8.1 | taint |
| `go-jwt-none-algorithm` | CWE-347, CWE-327 | 8.1 | pattern |
| `go-archive-zip-slip` | CWE-22 | 7.5 | taint |
| `go-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `go-jwt-hardcoded-key` | CWE-798 | 7.5 | pattern |
| `go-ldap-injection` | CWE-90 | 7.5 | taint |
| `go-mcp-tool-path-traversal` | CWE-22 | 7.5 | taint |
| `go-mcp-tool-ssrf` | CWE-918 | 7.5 | taint |
| `go-path-traversal` | CWE-22 | 7.5 | taint |
| `go-ssrf` | CWE-918 | 7.5 | taint |
| `go-tls-insecure-skip-verify` | CWE-295 | 7.4 | pattern |
| `go-cors-credentials-any-origin` | CWE-942 | 7.1 | pattern |
| `go-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `go-template-injection` | CWE-1336 | 6.5 | taint |
| `go-websocket-any-origin` | CWE-1385 | 6.5 | pattern |
| `go-open-redirect` | CWE-601 | 6.1 | taint |
| `go-template-trusted-type-tainted` | CWE-79 | 6.1 | taint |
| `go-xss-response-writer` | CWE-79 | 6.1 | taint |
| `go-crypto-gcm-nonce-reuse` | CWE-323, CWE-329 | 5.9 | pattern |
| `go-ssh-insecure-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `go-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `go-tls-weak-config` | CWE-327 | 5.9 | pattern |
| `go-weak-cipher` | CWE-327 | 5.9 | pattern |
| `go-weak-password-hash` | CWE-916, CWE-327 | 5.9 | pattern |
| `go-weak-rsa-key` | CWE-326 | 5.9 | pattern |
| `go-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `go-text-template-http-response` | CWE-79 | 5.4 | pattern |
| `go-crypto-gcm-short-tag` | CWE-326 | 5.3 | pattern |
| `go-grpc-insecure-connection` | CWE-319 | 5.3 | pattern |
| `go-jwt-parse-unverified` | CWE-347 | 5.3 | pattern |
| `go-math-rand-secret` | CWE-338 | 5.3 | pattern |
| `go-pprof-exposed` | CWE-489, CWE-200 | 5.3 | pattern |
| `go-world-writable-permissions` | CWE-732 | 4.4 | pattern |
| `go-cookie-missing-secure` | CWE-614 | 4.3 | pattern |
| `go-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `go-http-server-no-timeout` | CWE-400 | 3.7 | pattern |
| `go-insecure-temp-file` | CWE-377 | 3.3 | pattern |
| `go-cookie-missing-httponly` | CWE-1004 | 3.1 | pattern |

### Rust (31)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `rust-command-injection` | CWE-78 | 9.8 | taint |
| `rust-sql-injection` | CWE-89 | 8.8 | taint |
| `rust-archive-zip-slip` | CWE-22 | 7.5 | taint |
| `rust-hardcoded-cookie-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `rust-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `rust-ldap-injection` | CWE-90 | 7.5 | taint |
| `rust-path-traversal` | CWE-22 | 7.5 | taint |
| `rust-ssrf` | CWE-918 | 7.5 | taint |
| `rust-tls-verification-disabled` | CWE-295 | 7.4 | pattern |
| `rust-cors-credentials-any-origin` | CWE-942, CWE-346 | 7.1 | pattern |
| `rust-jwt-verification-disabled` | CWE-347 | 6.5 | pattern |
| `rust-template-injection` | CWE-1336 | 6.5 | taint |
| `rust-weak-password-hash` | CWE-916, CWE-759 | 6.5 | pattern |
| `rust-command-shell` | CWE-78 | 6.3 | pattern |
| `rust-open-redirect` | CWE-601 | 6.1 | taint |
| `rust-xss` | CWE-79 | 6.1 | taint |
| `rust-crypto-static-nonce` | CWE-329, CWE-323 | 5.9 | pattern |
| `rust-insecure-cipher-algorithm` | CWE-327 | 5.9 | pattern |
| `rust-ssh-host-key-not-verified` | CWE-322, CWE-295 | 5.9 | pattern |
| `rust-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `rust-weak-crypto-key-size` | CWE-326 | 5.9 | pattern |
| `rust-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `rust-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `rust-jwt-expiry-validation-disabled` | CWE-613 | 5.4 | pattern |
| `rust-template-autoescape-disabled` | CWE-79, CWE-116 | 5.4 | pattern |
| `rust-file-permissions-world-writable` | CWE-732, CWE-276 | 5.3 | pattern |
| `rust-insecure-random-token` | CWE-338, CWE-330 | 5.3 | pattern |
| `rust-cookie-security-disabled` | CWE-614, CWE-1004 | 4.3 | pattern |
| `rust-regex-injection` | CWE-1333, CWE-625 | 4.3 | taint |
| `rust-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `rust-weak-hash-algorithm` | CWE-328, CWE-327 | 3.7 | pattern |

### C# (48)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `csharp-code-injection` | CWE-94 | 9.8 | taint |
| `csharp-command-injection` | CWE-78, CWE-88 | 9.8 | taint |
| `csharp-jwt-signature-validation-disabled` | CWE-347 | 9.1 | pattern |
| `csharp-mcp-tool-command-injection` | CWE-78 | 9.0 | taint |
| `csharp-mcp-tool-sql-injection` | CWE-89 | 8.8 | taint |
| `csharp-sql-injection` | CWE-89 | 8.8 | taint |
| `csharp-insecure-deserialization` | CWE-502 | 8.1 | pattern |
| `csharp-mongodb-injection` | CWE-943 | 8.1 | taint |
| `csharp-newtonsoft-typenamehandling` | CWE-502 | 8.1 | pattern |
| `csharp-crypto-gcm-nonce-reuse` | CWE-323, CWE-329 | 7.5 | pattern |
| `csharp-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `csharp-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `csharp-ldap-injection` | CWE-90 | 7.5 | taint |
| `csharp-mcp-tool-path-traversal` | CWE-22 | 7.5 | taint |
| `csharp-mcp-tool-ssrf` | CWE-918 | 7.5 | taint |
| `csharp-path-traversal` | CWE-22 | 7.5 | taint |
| `csharp-ssrf` | CWE-918 | 7.5 | taint |
| `csharp-xpath-injection` | CWE-643 | 7.5 | taint |
| `csharp-xxe-xml-resolver` | CWE-611 | 7.5 | pattern |
| `csharp-zip-slip` | CWE-22 | 7.5 | taint |
| `csharp-tls-certificate-validation-disabled` | CWE-295 | 7.4 | pattern |
| `csharp-cors-credentials-any-origin` | CWE-942 | 7.1 | pattern |
| `csharp-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `csharp-unsafe-reflection` | CWE-470 | 6.5 | taint |
| `csharp-open-redirect` | CWE-601 | 6.1 | taint |
| `csharp-xss-raw-html` | CWE-79 | 6.1 | taint |
| `csharp-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `csharp-weak-cipher` | CWE-327 | 5.9 | pattern |
| `csharp-weak-password-hash` | CWE-916, CWE-327 | 5.9 | pattern |
| `csharp-weak-rsa-key` | CWE-326 | 5.9 | pattern |
| `csharp-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `csharp-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `csharp-jwt-lifetime-validation-disabled` | CWE-613 | 5.4 | pattern |
| `csharp-mass-assignment` | CWE-915 | 5.4 | pattern |
| `csharp-crypto-gcm-short-tag` | CWE-326 | 5.3 | pattern |
| `csharp-developer-exception-page` | CWE-209 | 5.3 | pattern |
| `csharp-identity-lockout-disabled` | CWE-307 | 5.3 | pattern |
| `csharp-regex-injection` | CWE-1333 | 5.3 | taint |
| `csharp-weak-random-secret` | CWE-338 | 5.3 | pattern |
| `csharp-weak-rsa-padding` | CWE-780 | 5.3 | pattern |
| `csharp-xml-dtd-processing-enabled` | CWE-776, CWE-611 | 5.3 | pattern |
| `csharp-jwt-issuer-audience-validation-disabled` | CWE-287 | 4.8 | pattern |
| `csharp-antiforgery-disabled` | CWE-352 | 4.3 | pattern |
| `csharp-cookie-missing-secure` | CWE-614 | 4.3 | pattern |
| `csharp-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `csharp-directory-browsing-enabled` | CWE-548 | 3.7 | pattern |
| `csharp-regex-redos` | CWE-1333 | 3.7 | pattern |
| `csharp-cookie-missing-httponly` | CWE-1004 | 3.1 | pattern |

### PHP (50)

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
| `php-tainted-mongodb-injection` | CWE-943 | 8.1 | taint |
| `php-tainted-unserialize` | CWE-502 | 8.1 | taint |
| `php-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `php-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `php-tainted-ldap-injection` | CWE-90 | 7.5 | taint |
| `php-tainted-path-traversal` | CWE-22 | 7.5 | taint |
| `php-tainted-ssrf` | CWE-918 | 7.5 | taint |
| `php-tainted-xpath-injection` | CWE-643 | 7.5 | taint |
| `php-laravel-unique-rule-ignore-injection` | CWE-89 | 7.3 | taint |
| `php-unrestricted-file-upload` | CWE-434 | 6.8 | taint |
| `php-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `php-tainted-variable-extraction` | CWE-621, CWE-473 | 6.5 | taint |
| `php-weak-password-hash` | CWE-916, CWE-327 | 6.5 | pattern |
| `php-wordpress-ajax-missing-capability-check` | CWE-862 | 6.5 | pattern |
| `php-wordpress-ajax-missing-nonce` | CWE-352 | 6.5 | pattern |
| `php-wordpress-privilege-escalation` | CWE-269, CWE-915 | 6.5 | taint |
| `php-xxe-entity-substitution` | CWE-611 | 6.5 | pattern |
| `php-tainted-xss` | CWE-79 | 6.1 | taint |
| `php-loose-hash-comparison` | CWE-697, CWE-1254 | 5.9 | pattern |
| `php-openssl-static-iv` | CWE-1204, CWE-329 | 5.9 | pattern |
| `php-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `php-tls-verification-disabled` | CWE-295 | 5.9 | pattern |
| `php-weak-cipher` | CWE-327 | 5.9 | pattern |
| `php-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `php-unserialize-unrestricted` | CWE-502 | 5.6 | pattern |
| `php-csv-formula-injection` | CWE-1236 | 5.4 | taint |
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
| `php-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `php-phpinfo-exposure` | CWE-200 | 3.7 | pattern |
| `php-regex-redos` | CWE-1333 | 3.1 | pattern |

### Ruby (42)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `ruby-code-injection` | CWE-95 | 9.8 | taint |
| `ruby-command-injection` | CWE-78 | 9.8 | taint |
| `ruby-rails-template-injection` | CWE-1336, CWE-94 | 9.8 | taint |
| `ruby-unsafe-deserialization` | CWE-502 | 9.8 | taint |
| `ruby-rails-sql-injection` | CWE-89 | 8.8 | taint |
| `ruby-unsafe-reflection` | CWE-470 | 8.1 | taint |
| `ruby-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `ruby-jwt-hardcoded-secret` | CWE-798 | 7.5 | pattern |
| `ruby-ldap-injection` | CWE-90 | 7.5 | taint |
| `ruby-path-traversal` | CWE-22 | 7.5 | taint |
| `ruby-rails-hardcoded-http-basic-auth` | CWE-798 | 7.5 | pattern |
| `ruby-rails-hardcoded-secret-key-base` | CWE-798, CWE-321 | 7.5 | pattern |
| `ruby-rails-render-path-injection` | CWE-22, CWE-73 | 7.5 | taint |
| `ruby-ssrf` | CWE-918 | 7.5 | taint |
| `ruby-xpath-injection` | CWE-643 | 7.5 | taint |
| `ruby-zip-slip` | CWE-22 | 7.5 | taint |
| `ruby-rails-erb-reflected-xss` | CWE-79 | 7.1 | pattern |
| `ruby-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `ruby-jwt-unverified-decode` | CWE-347 | 6.5 | pattern |
| `ruby-rails-mass-assignment` | CWE-915 | 6.5 | taint |
| `ruby-xml-external-entities` | CWE-611 | 6.5 | pattern |
| `ruby-rails-open-redirect` | CWE-601 | 6.1 | taint |
| `ruby-rails-xss` | CWE-79 | 6.1 | taint |
| `ruby-rails-cookie-serializer-marshal` | CWE-502 | 5.9 | pattern |
| `ruby-ssh-insecure-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `ruby-ssl-verify-disabled` | CWE-295 | 5.9 | pattern |
| `ruby-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `ruby-weak-password-hash` | CWE-916 | 5.9 | pattern |
| `ruby-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `ruby-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `ruby-rails-erb-unescaped-output` | CWE-79 | 5.4 | pattern |
| `ruby-insecure-random-token` | CWE-338 | 5.3 | pattern |
| `ruby-rails-detailed-exceptions` | CWE-209 | 5.3 | pattern |
| `ruby-regex-injection` | CWE-1333 | 5.3 | taint |
| `ruby-rsa-weak-key-size` | CWE-326 | 5.3 | pattern |
| `ruby-weak-cipher` | CWE-327 | 5.3 | pattern |
| `ruby-rails-csrf-protection-disabled` | CWE-352 | 4.3 | pattern |
| `ruby-rails-insecure-cookie` | CWE-1004, CWE-614 | 4.3 | pattern |
| `ruby-rails-json-html-escape-disabled` | CWE-79 | 4.3 | pattern |
| `ruby-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `ruby-rails-force-ssl-disabled` | CWE-319 | 3.7 | pattern |
| `ruby-regex-redos` | CWE-1333 | 2.2 | pattern |

### C and C++ (30)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `c-command-injection` | CWE-78 | 9.8 | taint |
| `c-sql-injection` | CWE-89 | 8.8 | taint |
| `c-buffer-overflow-tainted-length` | CWE-805, CWE-130 | 8.1 | taint |
| `c-buffer-overflow-tainted-copy` | CWE-120, CWE-121 | 7.8 | taint |
| `c-gets` | CWE-242, CWE-120 | 7.5 | pattern |
| `c-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `c-path-traversal` | CWE-22 | 7.5 | taint |
| `c-tls-verification-disabled` | CWE-295 | 7.4 | pattern |
| `c-format-string-injection` | CWE-134 | 7.3 | taint |
| `c-archive-extract-unsafe` | CWE-22, CWE-59 | 6.5 | taint |
| `c-double-free` | CWE-415 | 6.5 | pattern |
| `c-scanf-unbounded-string` | CWE-120, CWE-676 | 6.5 | pattern |
| `c-use-after-free` | CWE-416 | 6.5 | pattern |
| `c-xml-external-entities` | CWE-611, CWE-776 | 6.5 | pattern |
| `c-setuid-unchecked-return` | CWE-252, CWE-273 | 6.4 | pattern |
| `c-insecure-cipher-algorithm` | CWE-327 | 5.9 | pattern |
| `c-insecure-random` | CWE-338, CWE-330 | 5.9 | pattern |
| `c-weak-hash-signature` | CWE-328, CWE-327 | 5.9 | pattern |
| `c-weak-rsa-key` | CWE-326 | 5.9 | pattern |
| `c-weak-tls-config` | CWE-327, CWE-326 | 5.9 | pattern |
| `c-command-injection-local-input` | CWE-78 | 5.6 | taint |
| `c-unbounded-string-copy` | CWE-120, CWE-676 | 5.6 | pattern |
| `c-chroot-without-chdir` | CWE-243 | 5.3 | pattern |
| `c-cipher-ecb-mode` | CWE-327 | 5.3 | pattern |
| `c-insecure-temp-file` | CWE-377 | 5.3 | pattern |
| `c-format-string-non-literal` | CWE-134 | 5.0 | pattern |
| `c-access-toctou` | CWE-367 | 4.7 | pattern |
| `c-alloca-variable-size` | CWE-770, CWE-121 | 4.7 | pattern |
| `c-memset-sensitive-dead-store` | CWE-14 | 3.7 | pattern |
| `c-realloc-same-pointer` | CWE-401 | 3.3 | pattern |

### Swift (29)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `swift-command-injection` | CWE-78 | 9.8 | taint |
| `swift-sql-injection` | CWE-89 | 8.8 | taint |
| `swift-hardcoded-crypto-key` | CWE-321, CWE-798 | 7.5 | pattern |
| `swift-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `swift-path-traversal` | CWE-22 | 7.5 | taint |
| `swift-ssrf` | CWE-918 | 7.5 | taint |
| `swift-tls-verification-disabled` | CWE-295 | 7.4 | pattern |
| `swift-vapor-cors-credentials-any-origin` | CWE-942, CWE-346 | 7.1 | pattern |
| `swift-archive-extract-path-traversal` | CWE-22 | 6.5 | taint |
| `swift-weak-password-hash` | CWE-916, CWE-759 | 6.5 | pattern |
| `swift-xml-external-entities` | CWE-611 | 6.5 | pattern |
| `swift-open-redirect` | CWE-601 | 6.1 | taint |
| `swift-webview-script-injection` | CWE-79, CWE-749 | 6.1 | taint |
| `swift-cipher-ecb-mode` | CWE-327 | 5.9 | pattern |
| `swift-insecure-deserialization` | CWE-502 | 5.9 | pattern |
| `swift-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `swift-weak-cipher` | CWE-327 | 5.9 | pattern |
| `swift-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `swift-keychain-accessible-always` | CWE-311, CWE-922 | 5.5 | pattern |
| `swift-userdefaults-sensitive-data` | CWE-312, CWE-922 | 5.5 | pattern |
| `swift-webview-insecure-configuration` | CWE-200, CWE-272 | 5.4 | pattern |
| `swift-insecure-random-token` | CWE-338, CWE-330 | 5.3 | pattern |
| `swift-predicate-format-injection` | CWE-943 | 5.3 | pattern |
| `swift-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `swift-logging-sensitive-data` | CWE-532 | 4.3 | pattern |
| `swift-vapor-cookie-insecure` | CWE-1004, CWE-614 | 4.3 | pattern |
| `swift-regex-redos` | CWE-1333 | 3.7 | pattern |
| `swift-uiwebview-usage` | CWE-477, CWE-749 | 3.7 | pattern |
| `swift-weak-hash-algorithm` | CWE-328, CWE-327 | 3.7 | pattern |

### Elixir (29)

| Rule id | CWE | `security-severity` | Mode |
|---|---|---|---|
| `elixir-code-injection` | CWE-94, CWE-95 | 9.8 | taint |
| `elixir-command-injection` | CWE-78 | 9.8 | taint |
| `elixir-sql-injection` | CWE-89 | 8.8 | taint |
| `elixir-insecure-deserialization` | CWE-502 | 8.1 | taint |
| `elixir-unsafe-reflection` | CWE-470 | 8.1 | taint |
| `elixir-atom-exhaustion` | CWE-770, CWE-400 | 7.5 | taint |
| `elixir-jwt-hardcoded-secret` | CWE-798, CWE-321 | 7.5 | pattern |
| `elixir-path-traversal` | CWE-22 | 7.5 | taint |
| `elixir-phoenix-hardcoded-secret-key-base` | CWE-798, CWE-321 | 7.5 | pattern |
| `elixir-ssrf` | CWE-918 | 7.5 | taint |
| `elixir-tls-verification-disabled` | CWE-295 | 7.4 | pattern |
| `elixir-host-header-link-poisoning` | CWE-640, CWE-644 | 6.5 | taint |
| `elixir-weak-password-hash` | CWE-916, CWE-759 | 6.5 | pattern |
| `elixir-open-redirect` | CWE-601 | 6.1 | taint |
| `elixir-phoenix-xss` | CWE-79 | 6.1 | taint |
| `elixir-cipher-ecb-mode` | CWE-327 | 5.9 | pattern |
| `elixir-ssh-insecure-host-key` | CWE-322, CWE-295 | 5.9 | pattern |
| `elixir-timing-unsafe-secret-comparison` | CWE-208 | 5.9 | pattern |
| `elixir-weak-cipher` | CWE-327 | 5.9 | pattern |
| `elixir-weak-tls-version` | CWE-326, CWE-327 | 5.9 | pattern |
| `elixir-csv-formula-injection` | CWE-1236 | 5.4 | taint |
| `elixir-phoenix-heex-raw-output` | CWE-79 | 5.4 | pattern |
| `elixir-insecure-random-token` | CWE-338, CWE-330 | 5.3 | pattern |
| `elixir-regex-injection` | CWE-1333, CWE-625 | 5.3 | taint |
| `elixir-cookie-security-disabled` | CWE-1004, CWE-614 | 4.3 | pattern |
| `elixir-phoenix-csrf-protection-missing` | CWE-352 | 4.3 | pattern |
| `elixir-decompression-bomb` | CWE-409, CWE-400 | 3.7 | pattern |
| `elixir-weak-hash-algorithm` | CWE-328, CWE-327 | 3.7 | pattern |
| `elixir-regex-redos` | CWE-1333 | 3.1 | pattern |

## Limits

Read these before you rely on a clean scan.

- **One function at a time.** The taint analysis does not leave the function
  where the request value is read. A value handed to a helper, stored in a
  field, returned by another method or read back from a database is not
  followed. This is the main cause of missed vulnerabilities: on the public
  CVEs we replayed, most misses were flows across functions or files (see the
  table below). Opengrep's intra-file option (`--taint-intrafile`) was tried on
  the Java and C rules and left off: it added three true findings on eight
  Java repositories, but also two blocking false positives, one more timeout
  and up to 25 % of scan time, and on C it changed no finding and added stack
  overflows.
- **Known request sources only.** A source is a request accessor of a
  framework the rule names. A value that arrives through an application's own
  context wrapper, a message queue, a file, an Android `Intent` (outside
  `kotlin-command-injection` and the two `*-android-sqlite-injection` rules) or
  an Electron IPC handler is not a source. A Symfony action's route argument
  (`show(string $slug)`) is not one either.
- **Logic flaws are out of reach.** Missing authorisation, broken access
  control between tenants, business rules, race conditions and most
  authentication mistakes have no syntactic shape a rule can match.
- **Validation in another file.** A value checked by a model rule, a
  middleware or a schema declared elsewhere is still reported, because the
  check is not visible from the function.
- **Parsers.** Scala 3 files written without braces are not parsed. The
  arguments of Rust macros (`format!`, `html!`) are not followed. C macros are
  not expanded, and code in inactive `#if`/`#else` branches is analysed as if
  it ran. Very large Swift, Kotlin and TypeScript files can exceed the per-file
  timeout, and a rule that times out on a file reports nothing for it.
- **Templates.** ERB, EEx and HEEx are matched as text, inside one output tag.
  HAML and Slim templates are not covered. The two non-blocking template rules
  (`ruby-rails-erb-unescaped-output`, `elixir-phoenix-heex-raw-output`) point at
  HTML marked as safe: on real applications most of their findings are HTML the
  application rendered or sanitised itself, so they are a review list, not a
  list of vulnerabilities.
- **Rules below 7 are prompts for a review.** Rules that cannot tell from the
  code whether the pattern is exploitable (a flag that is absent, a name
  heuristic, a library version that is not visible, as for
  `python-yaml-full-loader`) stay below the blocking threshold on purpose.
- **Synthetic benchmarks overstate false positives.** Benchmarks such as the
  OWASP Benchmark pair each vulnerable case with a safe twin that differs by a
  dead branch or a value swapped in a collection. A rule that does not evaluate
  that logic reports both, which does not happen at that rate on real code.

## How the rules were tested

Every rule has an annotated test file: about 5,200 lines the rule must report
and 5,600 it must not, among them the false positives found on real code and
adversarial cases (aliases, wrappers, reassignments, look-alike safe calls).
`opengrep scan --test` passes on all of them; 77 known misses and 21 known
false positives are kept as `todoruleid:` / `todook:` cases, so they stay
visible.

Beyond the unit cases, the rules went through five kinds of checks.

**Real vulnerabilities, before and after the fix.** For 349 public CVEs across
the thirteen languages, the rules were run on the vulnerable revision and on
the fixed one. A rule counts only if it reports the vulnerable code and stops
reporting once it is fixed.

| Language | CVEs detected |
|---|---|
| Go and Rust | 40 of 69 |
| Java | 22 of 46 |
| PHP | 18 of 51 |
| Ruby | 6 of 30 |
| JavaScript and TypeScript | 5 of 60 |
| C# | 4 of 22 |
| C and C++ | 4 of 25 |
| Elixir | 3 of 11 |
| Kotlin and Scala | 3 of 27 |
| Swift | 0 of 8 |

Most of the misses are flows that cross a function or a file, or logic flaws.

**Benchmarks and deliberately vulnerable applications.**

| Target | Result |
|---|---|
| OWASP Benchmark (Java) | 86 % of the vulnerable cases reported; 50 to 67 % of the safe twins of the injection categories reported too |
| OWASP Benchmark (Python) | command injection 84 %, cross-site scripting 70 %, open redirect 92 % |
| Juliet C# (3,740 files) | every intraprocedural variant of the web sources reported for command, SQL, LDAP, XPath, path, redirect, XSS, reflection and code injection; no finding in a `Good` method |
| Juliet C | each of the four taint classes reports 152 to 304 cases each |
| OWASP Juice Shop | 11 of 17 documented code flaws |
| DVWA and a second vulnerable PHP application | 33 of 45 |
| Rails SQL injection reference queries | 34 of 35 |
| RailsGoat | 15 of 22 |
| Vulnerable Android applications | 16 of 23, plus 23 SQLite injections, all true |
| Vulnerable Go applications | 16 of 21 |
| play-webgoat (Scala) | 11 of 14 |
| Vulnerable iOS applications | 6 of 11 |
| Vulnerable Phoenix application | 2 of 5 |

**False positives on real applications.** Each rule was run on large
open-source applications of its language, and every finding at 7 or above was
read. A false positive became an `ok:` case and a change in the rule. For the
rules whose sink is rare in applications (argument injection, archive
extraction, template output), the findings were read on a wider sample of
public code instead.

**Repositories the rules had never seen.** 48 repositories were set aside and
never used to tune a rule. Each change to the rule set is scanned against them
before and after, and every finding gained or lost is read. The last change
set added no blocking finding on any of them; the findings it added are the
non-blocking template rules and findings on files that previously timed out.

**Performance.** The old and new rule sets are timed back to back on the
same machine on large repositories (monorepos of several thousand files per
language), and a change that adds timeouts or scan time is reworked or
dropped. Rule shapes that defeat Opengrep's file pre-filter (a regular
expression on a receiver name, a call pattern with no literal name) were
rewritten with explicit names for that reason.

## Layout

Each rule is one file, `<id>.yaml`, next to its annotated test file `<id>.<ext>`
(a C/C++ rule may have both a `.c` and a `.cpp` one):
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

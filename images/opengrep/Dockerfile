# cybedefend-scanners/opengrep: Opengrep (LGPL-2.1) with CybeDefend's own rules.
# Build from the repository root: docker build -f images/opengrep/Dockerfile .

# golang:1.26.11-alpine (multi-arch index)
FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine@sha256:ae52b5bc6ed045a9ed26ab03dc19327a802a9cc9aa8b27ed57f5c6b60579b0bb AS build
# Runs on the build machine; Go compiles for the target platform.
ARG TARGETOS TARGETARCH
ENV GOOS=${TARGETOS} GOARCH=${TARGETARCH}
ARG VERSION=dev
WORKDIR /build
COPY go.mod go.sum* ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/cybedefend-scanner ./cmd/cybedefend-scanner

# The Opengrep release binary, checked against the sha256 GitHub publishes
# for each asset of https://github.com/opengrep/opengrep/releases/tag/v2.1.0
FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine@sha256:ae52b5bc6ed045a9ed26ab03dc19327a802a9cc9aa8b27ed57f5c6b60579b0bb AS opengrep
# Runs on the build machine; downloads the target platform's binary.
ARG TARGETOS TARGETARCH
ENV GOOS=${TARGETOS} GOARCH=${TARGETARCH}
ARG OPENGREP_VERSION=v2.1.0
ARG OPENGREP_SHA256_AMD64=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_SHA256_ARM64=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) asset=opengrep_linux_x86; sum="${OPENGREP_SHA256_AMD64}" ;; \
      arm64) asset=opengrep_linux_aarch64; sum="${OPENGREP_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    wget -q -O /tmp/opengrep "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${asset}"; \
    echo "${sum}  /tmp/opengrep" | sha256sum -c -; \
    install -m 0755 /tmp/opengrep /out-opengrep

# Opengrep's release binary is linked against glibc.
# debian:bookworm-slim (multi-arch index)
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
COPY --from=opengrep /out-opengrep /usr/local/bin/opengrep
COPY --from=build /out/cybedefend-scanner /usr/local/bin/cybedefend-scanner
# What the image redistributes, each with its licence: our program, the Go
# runtime compiled into it, and the tool (THIRD_PARTY_NOTICES.md).
LABEL org.opencontainers.image.licenses="Apache-2.0 AND BSD-3-Clause AND LGPL-2.1-only"
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/licenses/cybedefend-scanners/
COPY licenses/go /usr/share/licenses/cybedefend-scanners/go/
COPY licenses/opengrep /usr/share/licenses/cybedefend-scanners/opengrep/
COPY rules/opengrep /opt/cybedefend-scanners/rules/opengrep
# The release binary is a one-file bundle that unpacks itself (244 MB) under
# XDG_CACHE_HOME, then runs from there. Unpacked once here, root-owned and
# read-only for uid 65532: a run writes none of it, and a noexec tmpfs at
# /tmp/cybedefend-scanner (Docker's --tmpfs default) does not stop it.
ENV XDG_CACHE_HOME=/opt/cybedefend-scanners/opengrep-cache
RUN XDG_CACHE_HOME=/opt/cybedefend-scanners/opengrep-cache opengrep --version > /dev/null \
    && chmod -R a+rX,go-w /opt/cybedefend-scanners/opengrep-cache
# The default --out (/tmp/cybedefend-scanner/results.sarif) is written by uid
# 65532, with the tools' HOME and TMPDIR under it: those three empty
# directories only are handed to it, nothing recursive.
RUN mkdir -p /tmp/cybedefend-scanner/home /tmp/cybedefend-scanner/tmp && chown 65532:65532 /tmp/cybedefend-scanner /tmp/cybedefend-scanner/home /tmp/cybedefend-scanner/tmp
WORKDIR /src
# Tools write their home and temporary files under the default --out
# directory, the only place a hardened run (--read-only --tmpfs
# /tmp/cybedefend-scanner) leaves writable. The image ships both; cybedefend-scanner
# creates them again when an empty tmpfs or emptyDir is mounted there.
ENV HOME=/tmp/cybedefend-scanner/home TMPDIR=/tmp/cybedefend-scanner/tmp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cybedefend-scanner", "run", "opengrep"]

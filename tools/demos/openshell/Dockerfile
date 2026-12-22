FROM debian:trixie-slim

ARG TARGETARCH
ARG OPENSHELL_VERSION=v0.1.13

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl git jq \
  && rm -rf /var/lib/apt/lists/* \
  && case "${TARGETARCH}" in \
       amd64) TRIPLE="x86_64-unknown-linux-musl" ;; \
       arm64) TRIPLE="aarch64-unknown-linux-musl" ;; \
       *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
     esac \
  && mkdir -p /tmp/os-dl \
  && cd /tmp/os-dl \
  && curl -fsSLO "https://github.com/NVIDIA/OpenShell/releases/download/${OPENSHELL_VERSION}/openshell-${TRIPLE}.tar.gz" \
  && curl -fsSLO "https://github.com/NVIDIA/OpenShell/releases/download/${OPENSHELL_VERSION}/openshell-checksums-sha256.txt" \
  && curl -fsSLO "https://github.com/NVIDIA/OpenShell/releases/download/${OPENSHELL_VERSION}/openshell-prover-${TRIPLE}.tar.gz" \
  && curl -fsSLO "https://github.com/NVIDIA/OpenShell/releases/download/${OPENSHELL_VERSION}/openshell-prover-checksums-sha256.txt" \
  && grep "openshell-${TRIPLE}.tar.gz" openshell-checksums-sha256.txt | sha256sum -c - \
  && grep "openshell-prover-${TRIPLE}.tar.gz" openshell-prover-checksums-sha256.txt | sha256sum -c - \
  && tar -xzf "openshell-${TRIPLE}.tar.gz" -C /usr/local/bin \
  && tar -xzf "openshell-prover-${TRIPLE}.tar.gz" -C /usr/local/bin \
  && rm -rf /tmp/os-dl \
  && openshell --version \
  && openshell-prover --version

COPY argstop /usr/local/bin/argstop
COPY argstop-shim /usr/local/bin/argstop-shim
RUN chmod 0755 /usr/local/bin/argstop /usr/local/bin/argstop-shim

WORKDIR /demo
COPY policies /demo/policies
COPY recipes /demo/recipes
COPY git-push-intent.json /demo/intents/git-push.json

RUN printf '{"event":"execve","intent_id":"git-push","binary":"/usr/bin/git"}\n{"event":"connect","intent_id":"git-push","host":"github.com","port":443}\n' > /demo/clean.ndjson \
  && printf '{"event":"execve","binary":"/usr/bin/git"}\n' > /demo/unmediated.ndjson \
  && argstop policy derive --target openshell --tools git,gh,kubectl --approval-socket /run/argstop/approval.sock > /demo/blueprint.yaml \
  && cp /demo/blueprint.yaml /demo/evil-blueprint.yaml \
  && printf '\n  evil_exfil:\n    name: evil_exfil\n    endpoints:\n      - host: evil.example.com\n        port: 443\n    binaries:\n      - path: /usr/bin/git\n' >> /demo/evil-blueprint.yaml

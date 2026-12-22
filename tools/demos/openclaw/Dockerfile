FROM node:24-trixie-slim

ARG OPENCLAW_VERSION=2026.12.18

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates git curl \
  && rm -rf /var/lib/apt/lists/* \
  && npm install -g "openclaw@${OPENCLAW_VERSION}" \
  && npm cache clean --force \
  && groupadd --system sandbox \
  && useradd --system --gid sandbox --create-home --home-dir /sandbox sandbox

COPY argstop-shim /usr/local/argstop/bin/argstop-shim
RUN chmod 0755 /usr/local/argstop/bin/argstop-shim \
  && mkdir -p /usr/local/argstop/shims /etc/argstop /run/argstop \
  && for tool in git gh kubectl; do \
       ln /usr/local/argstop/bin/argstop-shim "/usr/local/argstop/shims/${tool}"; \
     done \
  && chmod 0755 /usr/local/argstop/shims \
  && /usr/local/argstop/bin/argstop-shim canary

COPY plugin /opt/argstop-openclaw
COPY demo_hook.mjs /opt/demo_hook.mjs
RUN chmod 0644 /opt/demo_hook.mjs

# Public verification key only. Never copy the broker Ed25519 private key into the image.
COPY approval.pub /etc/argstop/approval.pub
RUN chmod 0644 /etc/argstop/approval.pub

ENV PATH="/usr/local/argstop/shims:${PATH}" \
    ARGSTOP_APPROVAL_SOCK="/run/argstop/approval.sock" \
    ARGSTOP_APPROVAL_VERIFY_KEY_FILE="/etc/argstop/approval.pub"

USER sandbox:sandbox
WORKDIR /sandbox

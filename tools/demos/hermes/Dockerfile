FROM python:3.12-slim-trixie

ARG HERMES_COMMIT=fefaa465a66ac35ff506b884f285005ab067c8f1

RUN DEBIAN_FRONTEND=noninteractive apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates git curl bash \
  && rm -rf /var/lib/apt/lists/* \
  && pip install --no-cache-dir -q ruamel.yaml python-dotenv requests psutil \
  && mkdir -p /opt/hermes-agent \
  && cd /opt/hermes-agent \
  && git init -q \
  && git remote add origin https://github.com/NousResearch/hermes-agent.git \
  && git fetch --depth 1 origin "${HERMES_COMMIT}" \
  && git checkout -q FETCH_HEAD \
  && rm -rf .git \
  && PYTHONPATH=/opt/hermes-agent python3 -c "from terminal_backends.plugin import SandboxedShell" \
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

COPY plugin /sandbox/.hermes/plugins/argstop
COPY demo_hermes.py /opt/demo_hermes.py
RUN chown -R sandbox:sandbox /sandbox/.hermes \
  && chmod 0644 /opt/demo_hermes.py

# Public verification key only. Never copy the broker Ed25519 private key into the image.
COPY approval.pub /etc/argstop/approval.pub
RUN chmod 0644 /etc/argstop/approval.pub

ENV PYTHONPATH="/opt/hermes-agent:/sandbox/.hermes/plugins" \
    ARGSTOP_APPROVAL_SOCK="/run/argstop/approval.sock" \
    ARGSTOP_APPROVAL_VERIFY_KEY_FILE="/etc/argstop/approval.pub"

USER sandbox:sandbox
WORKDIR /sandbox

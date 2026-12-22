import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";

const MAX_BODY_BYTES = 1024 * 1024;
const SHELL_META_RE = /[|&;`<>\n\r$]|\$\(/;
const ALLOW_DECISIONS = new Set(["allow", "approve", "allow-once", "allow-always", "auto_approve"]);

/**
 * Check whether an approval card matches an `autoApprove` tier.
 * Mirrors `AutoApproveTier::matches_intent` in `argstop-core`.
 *
 * @param {"none" | "local" | "reversible" | "all"} tier
 * @param {object} card
 * @returns {boolean}
 */
export function matchesAutoApproveTier(tier, card) {
  const normalized = String(tier ?? "none").trim().toLowerCase();
  if (normalized === "all") return true;
  if (normalized !== "local" && normalized !== "reversible") return false;
  const effect = card?.effect ?? "admin";
  const reversible = card?.reversible ?? "no";
  const destructive = Boolean(card?.destructive);
  const network = Array.isArray(card?.network) ? card.network : [];
  const safeEffect = effect === "read" || effect === "write";
  if (!safeEffect || reversible === "no" || destructive) return false;
  if (normalized === "local") return network.length === 0;
  return true;
}

function decisionIsApproved(decision) {
  if (decision === true) return true;
  if (typeof decision === "string") {
    return ALLOW_DECISIONS.has(decision.trim().toLowerCase());
  }
  if (!decision || typeof decision !== "object") return false;
  if (decision.approved === true) return true;
  if (typeof decision.decision === "string") {
    return ALLOW_DECISIONS.has(decision.decision.trim().toLowerCase());
  }
  return false;
}

/**
 * Send a zero-fork `classify` RPC over the argstop broker Unix socket.
 * Inlined so this plugin directory stays standalone when installed by `openclaw plugins install`.
 *
 * @param {string} socketPath
 * @param {string[]} argv
 * @param {string} [cwd]
 * @param {number} [timeoutMs]
 * @param {"none" | "local" | "reversible" | "all"} [autoApprove]
 * @returns {Promise<object>}
 */
export function classifyViaSocket(
  socketPath,
  argv,
  cwd = process.cwd(),
  timeoutMs = 5000,
  autoApprove = "none",
) {
  return new Promise((resolve, reject) => {
    const client = net.createConnection(socketPath);
    let buf = "";
    let settled = false;

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      client.destroy();
      fn(value);
    };

    const timer = setTimeout(() => {
      finish(reject, new Error(`argstop classify timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    client.on("connect", () => {
      const req = { op: "classify", argv, cwd };
      if (autoApprove && autoApprove !== "none") {
        req.auto_approve = autoApprove;
      }
      client.write(JSON.stringify(req) + "\n");
    });

    client.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl === -1) return;
      const line = buf.slice(0, nl).trim();
      try {
        const parsed = JSON.parse(line);
        if (parsed.error) {
          finish(reject, new Error(String(parsed.error)));
        } else {
          finish(resolve, parsed);
        }
      } catch (err) {
        finish(reject, new Error(`invalid JSON from argstop broker: ${err.message}`));
      }
    });

    client.on("end", () => {
      if (!settled) {
        finish(reject, new Error("argstop broker closed connection without replying"));
      }
    });

    client.on("error", (err) => {
      finish(reject, err);
    });
  });
}

/**
 * Split a simple shell command string into argv tokens.
 * Returns `null` when shell operators, substitutions, or unmatched quotes are present
 * so compound commands defer to post-expansion `argstop-shim` at `execve`.
 *
 * @param {string} command
 * @returns {string[] | null}
 */
export function splitSimpleArgv(command) {
  if (typeof command !== "string") return null;
  const trimmed = command.trim();
  if (!trimmed || SHELL_META_RE.test(trimmed)) return null;

  const tokens = [];
  let current = "";
  let quote = null;
  let escaping = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "\\") {
      escaping = true;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === "$") {
        return null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "$") {
      return null;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }

  if (escaping || quote !== null) return null;
  if (current.length > 0) tokens.push(current);
  return tokens.length > 0 ? tokens : null;
}

function bearerMatches(headerValue, expectedToken) {
  if (!expectedToken) return true;
  if (typeof headerValue !== "string") return false;
  const expected = Buffer.from(`Bearer ${expectedToken}`, "utf8");
  const actual = Buffer.from(headerValue, "utf8");
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

/**
 * Convert an `argstop broker --mode webhook` payload into an OpenClaw approval card.
 *
 * @param {object} payload
 */
export function formatOpenClawApprovalCard(payload) {
  const canonical = payload?.card;
  if (canonical && typeof canonical === "object") {
    const tool = canonical.tool ?? "unknown";
    const command = canonical.command ?? "unknown";
    const destructive = Boolean(canonical.destructive);
    return {
      title: canonical.title ?? `Approve ${tool} ${command}`,
      summary: canonical.summary ?? payload?.summary ?? `${tool} ${command}`,
      severity: canonical.severity ?? (destructive ? "critical" : "warning"),
      tool,
      command,
      argv: Array.isArray(canonical.argv) ? canonical.argv : [],
      cwd: canonical.cwd ?? null,
      effect: canonical.effect ?? "unknown",
      reversible: canonical.reversible ?? "unknown",
      destructive,
      network: Array.isArray(canonical.network) ? canonical.network : [],
      intentSha256: canonical.intent_sha256 ?? payload?.intent_sha256 ?? null,
      nonce: canonical.nonce ?? payload?.nonce ?? null,
      ttlMs: canonical.ttl_ms ?? payload?.ttl_ms ?? null,
    };
  }
  const intent = payload?.intent ?? {};
  const annotations = intent.annotations ?? {};
  const argv = Array.isArray(intent.argv) ? intent.argv : [];
  const tool = intent.tool ?? "unknown";
  const command = intent.command ?? "unknown";
  const destructive = Boolean(annotations.destructiveHint);
  return {
    title: `Approve ${tool} ${command}`,
    summary: payload?.summary ?? `${tool} ${command}`,
    severity: destructive ? "critical" : "warning",
    tool,
    command,
    argv,
    cwd: intent.cwd ?? null,
    effect: intent.effect ?? "unknown",
    reversible: intent.reversible ?? "unknown",
    destructive,
    network: Array.isArray(intent.network) ? intent.network : [],
    intentSha256: payload?.intent_sha256 ?? null,
    nonce: payload?.nonce ?? null,
    ttlMs: payload?.ttl_ms ?? null,
  };
}

/**
 * Build an OpenClaw `before_tool_call` handler backed by the broker Unix socket `classify` RPC.
 * Returns OpenClaw's real `BeforeToolCallResult`:
 * - `{ block: true, blockReason }` when denied
 * - `{ requireApproval: ... }` when `approvalMode === "openclaw-native"` and `decision === "ask"`
 * - `undefined` to allow or defer to post-expansion `argstop-shim` (no double prompts)
 *
 * @param {{
 *   socketPath?: string,
 *   approvalMode?: "shim-webhook" | "openclaw-native",
 *   autoApprove?: "none" | "local" | "reversible" | "all",
 *   fallbackOnUnclassified?: "defer_to_shim" | "deny" | "allow",
 * }} [options]
 */
export function createBeforeToolCallHandler({
  socketPath,
  approvalMode = "shim-webhook",
  autoApprove = "none",
  fallbackOnUnclassified = "defer_to_shim",
} = {}) {
  return async function beforeToolCall(event) {
    const activeSocket = socketPath ?? process.env.ARGSTOP_APPROVAL_SOCK;
    if (!activeSocket) return undefined;

    const params = event?.params ?? {};
    const cwd = typeof params.cwd === "string" && params.cwd ? params.cwd : process.cwd();
    const argv = Array.isArray(params.argv)
      ? params.argv.map(String)
      : splitSimpleArgv(params.command);

    if (!argv || argv.length === 0) {
      return undefined;
    }

    const res = await classifyViaSocket(activeSocket, argv, cwd, 5000, autoApprove);
    const decision = res.decision;
    const intent = res.intent ?? null;
    const annotations = intent?.annotations ?? null;

    if (decision === "allow") {
      return undefined;
    }
    if (decision === "deny") {
      return {
        block: true,
        blockReason: res.reason ?? "blocked by argstop contract",
      };
    }
    if (decision === "ask") {
      if (approvalMode === "openclaw-native") {
        const tool = intent?.tool ?? argv[0];
        const cmd = intent?.command ?? argv.slice(1).join(" ");
        return {
          requireApproval: {
            title: `Approve ${tool} ${cmd}`.trim(),
            description: `${argv.join(" ")} (effect=${intent?.effect ?? "unknown"}, reversible=${intent?.reversible ?? "unknown"})`,
            severity: annotations?.destructiveHint ? "critical" : "warning",
            timeoutMs: 120_000,
            allowedDecisions: ["allow-once", "allow-always", "deny"],
            pluginId: "argstop",
          },
        };
      }
      return undefined;
    }
    if (fallbackOnUnclassified === "deny") {
      return {
        block: true,
        blockReason: res.reason ?? "unclassified CLI command blocked by argstop policy",
      };
    }
    return undefined;
  };
}

/**
 * Start a local HTTP bridge receiving `argstop broker --mode webhook` requests
 * and forwarding structured approval cards to OpenClaw's approval handler.
 *
 * @param {{
 *   host?: string,
 *   port?: number,
 *   bearerToken?: string,
 *   autoApprove?: "none" | "local" | "reversible" | "all",
 *   requestApproval: (card: ReturnType<typeof formatOpenClawApprovalCard>) => Promise<{ approved?: boolean, decision?: string } | boolean | string>,
 * }} options
 */
export function createOpenClawApprovalBridge({
  host = "127.0.0.1",
  port = 0,
  bearerToken = "",
  autoApprove = "none",
  requestApproval,
}) {
  if (typeof requestApproval !== "function") {
    throw new Error("requestApproval callback is required");
  }

  let url = null;

  const server = http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/approve") {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ approved: false, reason: "not_found" }));
      return;
    }
    if (!bearerMatches(req.headers.authorization, bearerToken)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ approved: false, reason: "unauthorized" }));
      return;
    }

    const chunks = [];
    let bytes = 0;
    let aborted = false;

    req.on("data", (chunk) => {
      if (aborted) return;
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        aborted = true;
        res.writeHead(413, { "content-type": "application/json" });
        res.end(JSON.stringify({ approved: false, reason: "payload_too_large" }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", async () => {
      if (aborted) return;
      let payload;
      try {
        payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ approved: false, reason: "invalid_json" }));
        return;
      }

      try {
        const card = formatOpenClawApprovalCard(payload);
        if (matchesAutoApproveTier(autoApprove, card)) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ approved: true, autoApproved: true }));
          return;
        }
        const decision = await requestApproval(card);
        const approved = decisionIsApproved(decision);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ approved }));
      } catch {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ approved: false, reason: "handler_error" }));
      }
    });
  });

  return {
    server,
    get url() {
      return url;
    },
    async start() {
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          server.removeListener("error", reject);
          const addr = server.address();
          url = `http://${host}:${addr.port}/approve`;
          resolve(url);
        });
      });
      return url;
    },
    async stop() {
      await new Promise((resolve) => server.close(() => resolve()));
      url = null;
    },
  };
}

/**
 * Register the argstop plugin with an OpenClaw host API object.
 *
 * @param {{ on?: (hook: string, fn: Function) => void, requestApproval?: Function, pluginConfig?: object }} api
 * @param {object} [config]
 */
export function registerOpenClawPlugin(api, config = {}) {
  const autoApprove = config.autoApprove ?? "none";
  const beforeToolCall = createBeforeToolCallHandler({
    socketPath: config.approvalSocket,
    approvalMode: config.approvalMode ?? "shim-webhook",
    autoApprove,
    fallbackOnUnclassified: config.fallbackOnUnclassified ?? "defer_to_shim",
  });

  if (typeof api?.on === "function") {
    api.on("before_tool_call", beforeToolCall);
  }

  let bridge = null;
  if (typeof api?.requestApproval === "function") {
    const tokenEnv = config.webhookTokenEnv ?? "ARGSTOP_WEBHOOK_TOKEN";
    bridge = createOpenClawApprovalBridge({
      host: config.webhookHost ?? "127.0.0.1",
      port: config.webhookPort ?? 0,
      bearerToken: process.env[tokenEnv] ?? "",
      autoApprove,
      requestApproval: (card) => api.requestApproval(card),
    });
  }

  let brokerProc = null;
  const service = {
    id: "argstop-broker",
    async start() {
      let bridgeUrl = null;
      if (bridge) {
        bridgeUrl = await bridge.start();
      }
      if (config.manageBroker && !brokerProc) {
        const bin = config.argstopBin ?? "argstop";
        const mode = config.brokerMode ?? "webhook";
        const args = [
          "broker",
          "--mode",
          mode,
          "--auto-approve",
          autoApprove,
          "--session-ttl-secs",
          String(config.sessionTtlSecs ?? 0),
          "--quiet",
        ];
        if (config.approvalSocket) {
          args.push("--socket", config.approvalSocket);
        }
        if (config.keyFile && fs.existsSync(config.keyFile)) {
          args.push("--key-file", config.keyFile);
        }
        if (mode === "webhook" && bridgeUrl) {
          args.push("--webhook-url", bridgeUrl);
          if (config.webhookTokenEnv) {
            args.push("--webhook-token-env", config.webhookTokenEnv);
          }
        }
        brokerProc = spawn(bin, args, { stdio: "ignore" });
        brokerProc.on("exit", () => {
          brokerProc = null;
        });
      }
    },
    async stop() {
      if (brokerProc) {
        const proc = brokerProc;
        brokerProc = null;
        await new Promise((resolve) => {
          proc.once("exit", () => resolve());
          proc.kill("SIGTERM");
          setTimeout(() => resolve(), 2000).unref();
        });
      }
      if (bridge && bridge.url) {
        await bridge.stop();
      }
    },
  };

  if (typeof api?.registerService === "function" && (bridge || config.manageBroker)) {
    api.registerService(service);
  }

  return { beforeToolCall, bridge, service };
}

export default {
  id: "argstop",
  name: "argstop",
  description: "Post-expansion CLI classification and Ed25519 approval webhook bridge for OpenClaw.",
  register(api) {
    return registerOpenClawPlugin(api, api?.pluginConfig ?? {});
  },
};

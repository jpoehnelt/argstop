import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import openclawPlugin, {
  createBeforeToolCallHandler,
  createOpenClawApprovalBridge,
  splitSimpleArgv,
} from "./plugin.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function resolveBin(name) {
  for (const profile of ["debug", "release"]) {
    const candidate = path.join(repoRoot, "target", profile, name);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`missing ${name} binary; run cargo build --workspace first`);
}

function makeTempDir(prefix) {
  const base = os.platform() === "darwin" ? "/tmp" : os.tmpdir();
  return fs.mkdtempSync(path.join(base, prefix));
}

function initGitRepo(dir) {
  execFileSync("git", ["init", "-q", "-b", "main", dir]);
  execFileSync("git", ["-C", dir, "config", "user.name", "OpenClawTest"]);
  execFileSync("git", ["-C", dir, "config", "user.email", "openclaw@example.invalid"]);
  fs.writeFileSync(path.join(dir, "README"), "hello\n");
  execFileSync("git", ["-C", dir, "add", "README"]);
  execFileSync("git", ["-C", dir, "commit", "-q", "-m", "init"]);
}

async function waitForSocket(sockPath) {
  for (let i = 0; i < 60; i++) {
    if (fs.existsSync(sockPath)) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`socket did not appear at ${sockPath}`);
}

function runAsync(bin, args, opts) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => {
      stdout += c.toString("utf8");
    });
    child.stderr.on("data", (c) => {
      stderr += c.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("splitSimpleArgv defers compound or expanded shell commands", () => {
  assert.deepEqual(splitSimpleArgv("git status --short"), ["git", "status", "--short"]);
  assert.deepEqual(splitSimpleArgv("git commit -m 'hello world'"), [
    "git",
    "commit",
    "-m",
    "hello world",
  ]);
  assert.equal(splitSimpleArgv("git status | head -n 1"), null);
  assert.equal(splitSimpleArgv("git status && git push"), null);
  assert.equal(splitSimpleArgv("g=git; $g reset --hard HEAD"), null);
  assert.equal(splitSimpleArgv('git commit -m "$(id)"'), null);
});

test("default export registers cleanly without an initial approvalSocket", async () => {
  const hooks = new Map();
  const handle = openclawPlugin.register({
    pluginConfig: {},
    on(name, fn) {
      hooks.set(name, fn);
    },
  });
  assert.equal(openclawPlugin.id, "argstop");
  assert.equal(handle.bridge, null);
  const hook = hooks.get("before_tool_call");
  assert.ok(hook);
  const prev = process.env.ARGSTOP_APPROVAL_SOCK;
  delete process.env.ARGSTOP_APPROVAL_SOCK;
  try {
    assert.equal(await hook({ toolName: "exec", params: { command: "git status" } }), undefined);
  } finally {
    if (prev !== undefined) process.env.ARGSTOP_APPROVAL_SOCK = prev;
  }
});

test("OpenClaw plugin classifies via socket and bridges webhook approvals", async () => {
  const hostBin = resolveBin("argstop");
  const shimBin = resolveBin("argstop-shim");
  const dir = makeTempDir("am-openclaw-plugin-");
  const repo = path.join(dir, "repo");
  const sockPath = path.join(dir, "broker.sock");
  initGitRepo(repo);

  const cards = [];
  let nextApprove = false;
  let shouldThrow = false;
  const token = "openclaw-plugin-test-token";
  process.env.TEST_OPENCLAW_PLUGIN_TOKEN = token;

  const hooks = new Map();
  const api = {
    pluginConfig: {
      approvalSocket: sockPath,
      webhookTokenEnv: "TEST_OPENCLAW_PLUGIN_TOKEN",
      webhookPort: 0,
    },
    on(name, fn) {
      hooks.set(name, fn);
    },
    async requestApproval(card) {
      cards.push(card);
      if (shouldThrow) throw new Error("channel offline");
      return { approved: nextApprove };
    },
  };

  const { bridge } = openclawPlugin.register(api);
  const webhookUrl = await bridge.start();

  // Invalid bearer token is rejected with 401.
  const badAuth = await fetch(webhookUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer wrong-token",
    },
    body: JSON.stringify({}),
  });
  assert.equal(badAuth.status, 401);

  // Oversized payload is rejected with 413.
  const tooBig = await fetch(webhookUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${token}`,
    },
    body: "x".repeat(1024 * 1024 + 16),
  });
  assert.equal(tooBig.status, 413);

  const broker = spawn(
    hostBin,
    [
      "broker",
      "--mode",
      "webhook",
      "--webhook-url",
      webhookUrl,
      "--webhook-token-env",
      "TEST_OPENCLAW_PLUGIN_TOKEN",
      "--socket",
      sockPath,
    ],
    {
      env: { ...process.env, TEST_OPENCLAW_PLUGIN_TOKEN: token },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  try {
    await waitForSocket(sockPath);

    const beforeToolCall = hooks.get("before_tool_call");
    assert.ok(beforeToolCall, "before_tool_call hook registered");

    // Safe read returns undefined (allow).
    const safe = await beforeToolCall({
      toolName: "exec",
      params: { command: "git status --short", cwd: repo },
    });
    assert.equal(safe, undefined);

    // Smuggled flag returns real OpenClaw block result.
    const smuggled = await beforeToolCall({
      toolName: "exec",
      params: { command: "git -c core.sshCommand=id status", cwd: repo },
    });
    assert.equal(smuggled?.block, true);
    assert.ok(typeof smuggled?.blockReason === "string" && smuggled.blockReason.length > 0);

    // Default shim-webhook mode returns undefined on ask so shim prompts once.
    const gated = await beforeToolCall({
      toolName: "exec",
      params: { command: "git push --force origin HEAD", cwd: repo },
    });
    assert.equal(gated, undefined);

    // openclaw-native mode returns real OpenClaw requireApproval card.
    const nativeHook = createBeforeToolCallHandler({
      socketPath: sockPath,
      approvalMode: "openclaw-native",
    });
    const nativeAsk = await nativeHook({
      toolName: "exec",
      params: { command: "git push --force origin HEAD", cwd: repo },
    });
    assert.equal(nativeAsk?.requireApproval?.pluginId, "argstop");
    assert.equal(nativeAsk?.requireApproval?.severity, "critical");
    assert.deepEqual(nativeAsk?.requireApproval?.allowedDecisions, [
      "allow-once",
      "allow-always",
      "deny",
    ]);

    // Compound shell commands return undefined (defer to post-expansion argstop-shim).
    const compound = await beforeToolCall({
      toolName: "exec",
      params: { command: "sh -c 'g=git; $g reset --hard HEAD'", cwd: repo },
    });
    assert.equal(compound, undefined);

    // Live webhook enforcement: denied when handler returns false.
    nextApprove = false;
    const denied = await runAsync(
      hostBin,
      [
        "exec",
        "--mode",
        "webhook",
        "--webhook-url",
        webhookUrl,
        "--webhook-token-env",
        "TEST_OPENCLAW_PLUGIN_TOKEN",
        "--shim-bin",
        shimBin,
        "--tools",
        "git",
        "--",
        "git",
        "reset",
        "--hard",
        "HEAD",
      ],
      { cwd: repo, env: { ...process.env, TEST_OPENCLAW_PLUGIN_TOKEN: token } },
    );
    assert.equal(denied.status, 126, denied.stderr);
    assert.equal(cards.length, 1);
    assert.equal(cards[0].tool, "git");
    assert.equal(cards[0].command, "reset");
    assert.equal(cards[0].destructive, true);
    assert.ok(cards[0].intentSha256);
    assert.ok(cards[0].nonce);

    // Live webhook fails closed when approval channel throws.
    shouldThrow = true;
    const failedClosed = await runAsync(
      hostBin,
      [
        "exec",
        "--mode",
        "webhook",
        "--webhook-url",
        webhookUrl,
        "--webhook-token-env",
        "TEST_OPENCLAW_PLUGIN_TOKEN",
        "--shim-bin",
        shimBin,
        "--tools",
        "git",
        "--",
        "git",
        "reset",
        "--hard",
        "HEAD",
      ],
      { cwd: repo, env: { ...process.env, TEST_OPENCLAW_PLUGIN_TOKEN: token } },
    );
    assert.equal(failedClosed.status, 126, failedClosed.stderr);
    shouldThrow = false;

    // Live webhook approves obfuscated `sh -c` call after post-expansion interception.
    nextApprove = true;
    const approved = await runAsync(
      hostBin,
      [
        "exec",
        "--mode",
        "webhook",
        "--webhook-url",
        webhookUrl,
        "--webhook-token-env",
        "TEST_OPENCLAW_PLUGIN_TOKEN",
        "--shim-bin",
        shimBin,
        "--tools",
        "git",
        "--",
        "sh",
        "-c",
        "g=git; $g reset --hard HEAD",
      ],
      { cwd: repo, env: { ...process.env, TEST_OPENCLAW_PLUGIN_TOKEN: token } },
    );
    assert.equal(approved.status, 0, approved.stderr);
    assert.equal(cards.length, 3);
    assert.equal(cards[2].command, "reset");
  } finally {
    broker.kill("SIGTERM");
    await bridge.stop();
    delete process.env.TEST_OPENCLAW_PLUGIN_TOKEN;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("createOpenClawApprovalBridge fails closed on non-boolean result", async () => {
  const bridge = createOpenClawApprovalBridge({
    port: 0,
    requestApproval: async () => ({ approved: "yes" }),
  });
  const url = await bridge.start();
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ intent: { tool: "git", command: "push" } }),
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { approved: false });
  } finally {
    await bridge.stop();
  }
});

test("createOpenClawApprovalBridge honors autoApprove, canonical card, and decision strings", async () => {
  let calls = 0;
  const seen = [];
  const bridge = createOpenClawApprovalBridge({
    port: 0,
    autoApprove: "local",
    requestApproval: async (card) => {
      calls += 1;
      seen.push(card);
      return { decision: "allow-once" };
    },
  });
  const url = await bridge.start();
  try {
    const autoRes = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        card: {
          title: "Approve git rebase",
          severity: "warning",
          tool: "git",
          command: "rebase",
          argv: ["git", "rebase", "main"],
          effect: "write",
          reversible: "partial",
          destructive: false,
          network: [],
          intent_sha256: "abc123",
          nonce: "n1",
          ttl_ms: 30000,
        },
      }),
    });
    assert.deepEqual(await autoRes.json(), { approved: true, autoApproved: true });
    assert.equal(calls, 0);

    const promptRes = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        card: {
          title: "Approve git reset",
          severity: "critical",
          tool: "git",
          command: "reset",
          argv: ["git", "reset", "--hard", "HEAD"],
          effect: "delete",
          reversible: "no",
          destructive: true,
          network: [],
          intent_sha256: "def456",
          nonce: "n2",
          ttl_ms: 30000,
        },
      }),
    });
    assert.deepEqual(await promptRes.json(), { approved: true });
    assert.equal(calls, 1);
    assert.equal(seen[0].severity, "critical");
    assert.equal(seen[0].intentSha256, "def456");
  } finally {
    await bridge.stop();
  }
});

test("registerOpenClawPlugin registers lifecycle service and openclaw-native allows allow-always", async () => {
  const services = [];
  const hooks = new Map();
  const res = openclawPlugin.register({
    pluginConfig: {
      webhookPort: 0,
      approvalMode: "openclaw-native",
      approvalSocket: "/tmp/nonexistent-unused.sock",
    },
    on(name, fn) {
      hooks.set(name, fn);
    },
    requestApproval: async () => ({ decision: "allow-always" }),
    registerService(svc) {
      services.push(svc);
    },
  });
  assert.equal(services.length, 1);
  assert.equal(services[0].id, "argstop-broker");
  await services[0].start();
  assert.ok(res.bridge.url);
  await services[0].stop();
  assert.equal(res.bridge.url, null);
});

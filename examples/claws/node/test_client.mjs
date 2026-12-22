import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { classifyViaSocket, createClawPermissionGate } from "./argstop_client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function resolveBin(name) {
  const candidates = [
    path.join(repoRoot, "target", "debug", name),
    path.join(repoRoot, "target", "release", name),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`missing ${name} binary; run cargo build --workspace first`);
}

function makeTempDir(prefix) {
  const base = os.platform() === "darwin" ? "/tmp" : os.tmpdir();
  return fs.mkdtempSync(path.join(base, prefix));
}

function initGitRepo(dir) {
  execFileSync("git", ["init", "-q", "-b", "main", dir]);
  execFileSync("git", ["-C", dir, "config", "user.name", "ClawTest"]);
  execFileSync("git", ["-C", dir, "config", "user.email", "claw@example.invalid"]);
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

test("classifyViaSocket and webhook broker allow/deny end-to-end", async () => {
  const hostBin = resolveBin("argstop");
  const shimBin = resolveBin("argstop-shim");
  const dir = makeTempDir("am-node-claw-");
  const repo = path.join(dir, "repo");
  const sockPath = path.join(dir, "broker.sock");
  initGitRepo(repo);

  const seen = [];
  let nextApprove = false;
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => {
      body += c.toString("utf8");
    });
    req.on("end", () => {
      seen.push({ auth: req.headers.authorization, body: JSON.parse(body) });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ approved: nextApprove }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const webhookUrl = `http://127.0.0.1:${port}/approve`;

  const broker = spawn(
    hostBin,
    [
      "broker",
      "--mode",
      "webhook",
      "--webhook-url",
      webhookUrl,
      "--webhook-token-env",
      "TEST_WEBHOOK_TOKEN",
      "--socket",
      sockPath,
    ],
    {
      env: { ...process.env, TEST_WEBHOOK_TOKEN: "secret-node-token" },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  try {
    await waitForSocket(sockPath);

    const gate = createClawPermissionGate(sockPath);
    const readRes = await gate.check(["git", "status"], repo);
    assert.equal(readRes.decision, "allow");
    assert.equal(readRes.annotations?.readOnlyHint, true);

    const delRes = await classifyViaSocket(sockPath, ["gh", "repo", "delete", "org/repo"], repo);
    assert.equal(delRes.decision, "ask");
    assert.equal(delRes.intent?.annotations?.destructiveHint, true);

    const unknownRes = await classifyViaSocket(sockPath, ["unknown-claw-tool"], repo);
    assert.equal(unknownRes.decision, "unclassified");

    // Verify `argstop exec --mode webhook` denies then approves `git reset --hard HEAD`.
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
        "TEST_WEBHOOK_TOKEN",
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
      {
        cwd: repo,
        env: { ...process.env, TEST_WEBHOOK_TOKEN: "secret-node-token" },
      },
    );
    assert.equal(denied.status, 126, denied.stderr);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].auth, "Bearer secret-node-token");
    assert.equal(seen[0].body.intent.tool, "git");
    assert.equal(seen[0].body.intent.command, "reset");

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
        "TEST_WEBHOOK_TOKEN",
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
      {
        cwd: repo,
        env: { ...process.env, TEST_WEBHOOK_TOKEN: "secret-node-token" },
      },
    );
    assert.equal(approved.status, 0, approved.stderr);
    assert.equal(seen.length, 2);
  } finally {
    broker.kill("SIGTERM");
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

import readline from "node:readline";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = process.env.AM_DEMO_REPO_ROOT || path.resolve(__dirname, "../../..");
const pluginMod = await import(
  pathToFileURL(path.join(repoRoot, "examples/claws/openclaw/plugin.mjs")).href
);

const port = Number(process.env.PORT ?? "8787");
const bearerToken = process.env.ARGSTOP_WEBHOOK_TOKEN ?? "";

const rl = readline.createInterface({ input: process.stdin });
const lines = [];
const waiters = [];

rl.on("line", (line) => {
  const waiter = waiters.shift();
  if (waiter) {
    waiter(line);
  } else {
    lines.push(line);
  }
});

function nextLine() {
  if (lines.length > 0) return Promise.resolve(lines.shift());
  return new Promise((resolve) => waiters.push(resolve));
}

const bridge = pluginMod.createOpenClawApprovalBridge({
  host: "127.0.0.1",
  port,
  bearerToken,
  async requestApproval(card) {
    const argv = Array.isArray(card.argv) && card.argv.length > 0 ? card.argv.join(" ") : card.summary;
    const sha = card.intentSha256 ? `${card.intentSha256.slice(0, 16)}...` : "none";
    console.log("");
    console.log("[OpenClaw /approve webhook card]");
    console.log(`Title:  ${card.title}`);
    console.log(`Argv:   ${argv}`);
    console.log(`Cwd:    ${card.cwd ?? "unknown"}`);
    console.log(`Effect: ${card.effect} (reversible: ${card.reversible}, destructive: ${card.destructive})`);
    console.log(`Intent: ${sha}`);
    process.stdout.write("Approve? [y/N]: ");
    const answer = await nextLine();
    return { approved: /^y(es)?$/i.test(answer.trim()) };
  },
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    rl.close();
    bridge.stop().finally(() => process.exit(0));
  });
}

await bridge.start();

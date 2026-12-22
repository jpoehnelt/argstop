import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const command = process.argv.slice(2).join(" ").trim();
if (!command) {
  console.error("usage: node /opt/demo_hook.mjs <command>");
  process.exit(2);
}

const pluginPath = path.join(os.homedir(), ".openclaw", "extensions", "argstop", "plugin.mjs");
const mod = await import(pathToFileURL(pluginPath).href);
const plugin = mod.default;

const hooks = new Map();
plugin.register({
  pluginConfig: {
    approvalSocket: process.env.ARGSTOP_APPROVAL_SOCK,
    approvalMode: "shim-webhook",
  },
  on(name, fn) {
    hooks.set(name, fn);
  },
});

const beforeToolCall = hooks.get("before_tool_call");
if (typeof beforeToolCall !== "function") {
  console.error("error: argstop plugin did not register before_tool_call");
  process.exit(1);
}

const result = await beforeToolCall({
  toolName: "exec",
  params: { command, cwd: process.cwd() },
});

if (result?.block) {
  console.log(`before_tool_call -> BLOCK: ${result.blockReason}`);
  process.exit(126);
}

console.log("before_tool_call -> pass (allow / defer to shim)");

import { createOpenClawApprovalBridge } from "./plugin.mjs";

/**
 * Standalone HTTP webhook bridge for `argstop broker --mode webhook`.
 *
 * Replace `requestApproval` with a call to your Slack, Telegram, Discord,
 * or OpenClaw Gateway `/approve` channel handler. Return `{ approved: true }`
 * only after an out-of-band human approves the exact `intentSha256`.
 */
const port = Number(process.env.PORT ?? "8787");
const expectedToken = process.env.WEBHOOK_BEARER_TOKEN ?? "";

const bridge = createOpenClawApprovalBridge({
  host: "127.0.0.1",
  port,
  bearerToken: expectedToken,
  async requestApproval(card) {
    console.log("approval request:", {
      intentSha256: card.intentSha256,
      nonce: card.nonce,
      summary: card.summary,
    });
    if (process.env.AUTO_APPROVE_FOR_DEMO === "1") {
      return { approved: true };
    }
    return { approved: false };
  },
});

const url = await bridge.start();
console.log(`argstop webhook approver listening on ${url}`);

import net from "node:net";

/**
 * Send a `classify` RPC over the argstop broker Unix socket without forking a process.
 *
 * @param {string} socketPath
 * @param {string[]} argv
 * @param {string} [cwd]
 * @param {number} [timeoutMs]
 * @returns {Promise<object>}
 */
export function classifyViaSocket(
  socketPath,
  argv,
  cwd = process.cwd(),
  timeoutMs = 5000,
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
      const req = JSON.stringify({ op: "classify", argv, cwd }) + "\n";
      client.write(req);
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
 * Build a reusable claw permission gate backed by the broker Unix socket.
 *
 * @param {string} socketPath
 */
export function createClawPermissionGate(socketPath) {
  return {
    /**
     * Evaluate a parsed argv invocation and return decision + MCP annotations.
     *
     * @param {string[]} argv
     * @param {string} [cwd]
     */
    async check(argv, cwd = process.cwd()) {
      const result = await classifyViaSocket(socketPath, argv, cwd);
      const annotations = result.intent?.annotations ?? null;
      return {
        decision: result.decision,
        annotations,
        intent: result.intent ?? null,
        reason: result.reason ?? null,
      };
    },
  };
}

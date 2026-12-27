// Stands in for Claude Code in stream-json mode with a host that answers permission
// prompts (--permission-prompt-tool stdio), as the web interface starts it: one init,
// then per user message: "run X" asks the host for Bash with Enclawed's reason (as a
// hook's ask reaches the host) and, if allowed, runs nothing but reports it; anything
// else is answered with text. An interrupt ends the turn with an error result.
import readline from "node:readline";

const out = (m) => process.stdout.write(`${JSON.stringify(m)}\n`);
process.stderr.write("enclawed-code: a notice from the launcher\n");
out({ type: "system", subtype: "init", session_id: "sess-1", cwd: process.cwd(), model: "fake-model", permissionMode: "default", tools: ["Bash"] });
let n = 0;
const waiting = new Map();
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const m = JSON.parse(line);
  if (m.type === "user") {
    const text = m.message.content.map((b) => b.text).join("");
    const run = /^run (.+)$/.exec(text);
    if (!run) {
      out({ type: "assistant", message: { role: "assistant", content: [{ type: "text", text: `You said **${text}**` }] } });
      out({ type: "result", subtype: "success", is_error: false, num_turns: 1, total_cost_usd: 0.01, result: "ok" });
      return;
    }
    const rid = `req-${++n}`;
    const input = { command: run[1], description: "Run it" };
    out({ type: "assistant", message: { role: "assistant", content: [{ type: "tool_use", id: `tu-${n}`, name: "Bash", input }] } });
    waiting.set(rid, { input, id: `tu-${n}` });
    out({ type: "control_request", request_id: rid, request: { subtype: "can_use_tool", tool_name: "Bash", display_name: "Bash", input, tool_use_id: `tu-${n}`, description: "Run it", hook_ask_reason: "Enclawed: this command reaches the network" } });
    return;
  }
  if (m.type === "control_response") {
    const r = m.response;
    const w = waiting.get(r.request_id);
    waiting.delete(r.request_id);
    const allowed = r.response.behavior === "allow";
    out({ type: "user", message: { role: "user", content: [{ type: "tool_result", tool_use_id: w.id, is_error: !allowed, content: allowed ? `ran ${r.response.updatedInput.command}` : r.response.message }] } });
    out({ type: "result", subtype: "success", is_error: false, num_turns: 2, total_cost_usd: 0.02, result: "done" });
    return;
  }
  if (m.type === "control_request" && m.request.subtype === "interrupt") {
    for (const rid of waiting.keys()) {
      out({ type: "control_cancel_request", request_id: rid });
    }
    waiting.clear();
    out({ type: "control_response", response: { subtype: "success", request_id: m.request_id } });
    out({ type: "result", subtype: "error_during_execution", is_error: true, num_turns: 1 });
  }
});
rl.on("close", () => process.exit(0));

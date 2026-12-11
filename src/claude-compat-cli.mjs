// `node claude-compat-cli.mjs <claude path> <version>`: run Enclawed Code's compatibility check
// (claude-compat.mjs) on that binary, record the result, and print it as one JSON line. Exit 0
// when it passed, 1 when it failed, 2 on a usage error. Used by the launcher (synchronously,
// before the first session with a new Claude Code) and by `ecwctl claude check`.
import { checkClaudeCompat } from "./claude-compat.mjs";

const [claudePath, version] = process.argv.slice(2);
if (!claudePath || !/^\d+\.\d+\.\d+$/.test(version ?? "")) {
  process.stderr.write("usage: claude-compat-cli.mjs <claude path> <version>\n");
  process.exit(2);
}
const r = await checkClaudeCompat({ claudePath, version });
process.stdout.write(`${JSON.stringify(r)}\n`);
process.exit(r.ok ? 0 : 1);

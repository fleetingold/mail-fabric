// Test fixture: take the quota lock and hold it until killed. Used to prove
// that a live cross-process holder makes a second process fail closed with
// E_UNAVAILABLE/quota_lock_timeout instead of corrupting the state.
import fs from "node:fs";

const file = process.argv[2];
if (!file) {
  console.error("usage: quota-lock-holder.mjs <lock-path>");
  process.exit(3);
}
fs.writeFileSync(file, `${JSON.stringify({ pid: process.pid, token: "test-holder", at: new Date().toISOString() })}\n`, {
  mode: 0o600,
});
process.stdout.write("ready\n");
setInterval(() => {}, 1_000);

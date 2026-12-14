// Multiprocess helper for the static-partition exactness test. Each process
// owns one broker state directory and races the others against the same fixed
// window; the parent sums the admitted units.
import { GRANT_WINDOW_MS, checkGrantQuota } from "../../src/grant-quota.mjs";

const [dir, grantId, limitRaw, nowIso, attemptsRaw] = process.argv.slice(2);
const limit = Number(limitRaw);
const attempts = Number(attemptsRaw);
const lease = {
  role: "ops",
  role_epoch: 1,
  fence: 1,
  lease_id: "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  expires_at: new Date(Date.parse(nowIso) + 4 * GRANT_WINDOW_MS).toISOString(),
};

let allowed = 0;
let denied = 0;
for (let index = 0; index < attempts; index += 1) {
  const decision = checkGrantQuota(
    dir,
    { grant_id: grantId, limit, role_lease: lease },
    { now: nowIso }
  );
  if (decision.allowed) allowed += 1;
  else denied += 1;
}
process.stdout.write(`${JSON.stringify({ pid: process.pid, allowed, denied })}\n`);

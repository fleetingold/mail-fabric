# Broker HA boundary — single broker, shared volume, multi-broker

Date: 2026-12-14.
Status: **design boundary + operator procedure, no HA implementation and no runtime change.**
Base: `mail-fabric` `master` @ `1968d5c`; worktree `..\mail-fabric-m51-ops-ha`; branch
`feat/m51-ops-ha-20261214`.

This document answers one question: **what may an operator safely claim and do today** when a
transport broker must survive a restart or a host failure? It does not add Redis, a database,
consensus, leader election, quorum, automatic failover or a second writer.

## 1. Facts the boundary is built on

| Fact | Anchor |
|---|---|
| The state directory is the durable authority: one fsynced journal append is the dedup + spool transaction; the ack is sent only after the fsync. | `packages/core/impl/node/src/transport/journal.mjs:450`, `packages/core/impl/node/src/transport/server.mjs:474` |
| Dedup keys, spool order and the replay cache are rebuilt from all segments at open; a crash may truncate only an unacknowledged active tail. | `packages/core/impl/node/src/transport/journal.mjs:311`; `docs/journal-retention-20261213.md` |
| There is **no cross-process broker lock**. Two `transport-serve` processes pointed at one state directory both open, both append with `O_APPEND`, and both keep independent in-memory dedup/replay/segment state. | no lock in `journal.mjs:311-360` / `:481`; the locks that do exist protect quota/grant state (`quota.mjs`, `grant-quota.mjs`, `grant-quota-shared.mjs`), not the journal or a broker instance |
| Duplicate recognition is per journal: a retry to the same broker (or a cold standby that has the same journal) returns `duplicate`; a different state directory does not know the key. | `server.mjs:490-500` |
| Maintenance assumes it is the only writer; there is no maintenance lock or timer. | `docs/journal-retention-20261213.md` §CLI / §Not done |
| Quota Shape B is same-host shared-directory coordination only, with `O_EXCL` locks and a live-lease fail-closed rule. Multi-host shared volumes were not probed. | `docs/m23-shared-shard-20261214.md`; `docs/audit/known-limitations-20261214.md` KL-21 |
| Trust/TLS material and the journal policy are external files read at startup; they are not replicated by the broker. | `packages/core/impl/node/src/transport/cli.mjs:116-170` |
| Node and Go handle SIGINT/SIGTERM and close the listener/sockets; Rust has no signal handler in the serve path, so a signal terminates the process. In all cases in-flight connections are not drained after close. | `server.mjs:612`; `go/cmd/mf-broker/main.go:348`; `rust/src/transport/server.rs:341` |

The consequential fact is the third row: **one state directory has exactly one writer.** A
shared volume does not change that; it only changes which host can hold the writer.

## 2. Topology classes

| Class | Shape | Status | RPO / RTO | Boundary |
|---|---|---|---|---|
| **A. Single broker, local volume** | one process, one local state directory | **supported baseline** | RPO 0 for acked records on the volume; RTO = operator restart (not claimed) | single point of failure; disk/host loss loses unbacked-up records |
| **B. Cold standby, same host, same state directory** | old process stopped, new process started on the same directory | **supported as a manual restart**, not automatic failover | RPO 0 for acked records (same volume); RTO = detect + stop + start + verify | requires a verified stop; no overlap; no health-based takeover |
| **C. Cold standby, copied state directory** | copy while stopped, start elsewhere | **supported as restore/DR**, not continuous replication | RPO = last verified copy; RTO = copy + start + verify | no snapshot while live; copy is a point-in-time operation |
| **D. Same-host shared volume, one writer** | two hosts/processes share a block volume but only one is active | **not probed / not supported as HA** | cannot be claimed | no broker lock; volume must not be mounted by two writers; maintenance must be exclusive |
| **E. Multi-host shared volume, active/active** | two writers on one journal | **unsupported and unsafe** | no RPO/RTO claim | interleaved appends, divergent dedup, rotation races; filesystem semantics (SMB/NFS/object store) are not a lock |
| **F. Multi-broker, separate state directories** | independent brokers, traffic pinned per broker | **degraded, not one logical broker** | per broker only | no global dedup/replay/quota; a retry through another broker can be accepted again; routing must pin and must not cross-retry |
| **G. Leader election / quorum / automatic failover** | consensus or external coordination | **out of scope (P0)** | not claimed | no Redis/DB, no consensus, no leader election, no quorum, no automatic promotion |

### 2.1 What "supported" means here

Supported means the procedure uses only documented behavior and can be verified after the
fact. It does **not** mean an SLO was measured. This slice makes no availability percentage
claim and no RTO number; those are proposed in
`docs/ops/metrics-slo-capacity-20261214.md` and must be measured before being quoted.

## 3. Manual failover procedure (classes A/B/C)

Use this for a planned restart or after a host failure. It is operator-driven; nothing in the
broker detects a dead peer or promotes a standby.

1. **Isolate the old writer.** Stop the broker or confirm the host/process is gone. Verify the
   PID no longer exists and the endpoint is free. Never start the standby while the old
   process may still be writing.
2. **Choose the state source.**
   - same host, same state directory: use it unchanged;
   - copied standby: use the last verified copy, not a live copy;
   - shared volume: only if the volume is guaranteed single-writer and was cleanly unmounted
     from the old host. Class D remains unprobed; treat it as a risk decision, not a default.
3. **Start the standby** with the same binary/version, the same `--trust`, TLS material,
   journal policy and realm configuration. A different version or trust root is a different
   change and needs its own dry-run/verification.
4. **Verify before routing traffic:**
   - process prints `MF_TRANSPORT_READY`;
   - `journal.records` and segment inventory match the pre-failure facts (or the verified
     backup's facts);
   - `journal.truncated_bytes == 0` unless the failure is the documented unacknowledged-tail
     recovery, and `journal.rotation_error == null`;
   - `transport-spool` parses the journal;
   - one known envelope gets `accepted`; the same envelope gets `duplicate`.
5. **Route traffic** using the deployment's own mechanism (service manager, load balancer,
   DNS, client list). The broker has no service discovery or failover protocol.
6. **Record** detect time, stop time, start time, verification time, journal counts, binary
   version and the state source. If a backup was used, record the backup path and age.

If step 4 fails, do not keep routing traffic. Stop the standby, preserve the state directory,
and restore/repair from a verified backup. Do not run maintenance to "fix" a corrupt journal.

## 4. Failure degradation matrix

| Event | Broker behavior | Effect on data | Operator action |
|---|---|---|---|
| **Broker crash (kill/power loss)** | no new acks; committed records survive | acked records durable; a request whose append completed before the ack but whose ack was not observed can be retried and becomes `duplicate`; an incomplete active tail is truncated at open | restart (class A/B), verify spool/dedup; accept that unacked requests must be retried by clients |
| **Graceful stop (SIGINT/SIGTERM)** | Node/Go close listener and sockets; Rust terminates | same as crash from the client's view; no drain | stop, verify process/endpoint, restart if needed |
| **Journal append failure (disk full, IO error, permission)** | append throws; server sends `E_INTERNAL` (retryable) and closes the connection; no accepted ack | the record is not claimed durable; a partial write may exist and is handled as an incomplete tail at next open | free space/fix IO/ACL; restart; spool-verify; do not assume the failed send was accepted |
| **State directory missing/unreadable at start** | `transport-serve` fails to start (configuration/IO error), no serving | none | restore the directory or fix permissions; do not start with an empty directory if the journal is expected |
| **Rotation failure** | append continues in the active file; `rotation_error` is reported | no data loss; unbounded active-file growth | alert; stop and inspect the directory/filesystem; fix and restart; do not hand-rotate while live |
| **Retention apply failure** | report `ok=false` with `applied.errors`; server continues (except `apply_on_open=true` at open, where startup fails) | partial deletes/compactions may have completed; active file is not deleted | stop; dry-run to see residual plan; restore backup if consistency is unclear |
| **Quota store missing/corrupt/locked** | `E_UNAVAILABLE` fail-closed; no admit | no new accepted records | repair/restore quota state; a local `mode=off` is a deliberate policy change, not a silent fallback |
| **Policy registry unavailable** | deny/fail-closed; no admit | no new accepted records | restore registry; do not bypass with `off` unless that is the approved incident action |
| **Trust/TLS expired, revoked or unreadable** | handshake/startup fails | no new admits | renew/restore material; restart; verify with a known client |
| **Clock skew** | `E_CLOCK` rejects envelopes outside the trust window | no new accepts for affected envelopes | fix NTP/clock; do not widen the skew window for production without review |
| **Second broker on the same state directory** | both processes run; **no error is raised** | undefined: interleaved appends, independent dedup, rotation races | never do this; if it happened, stop both, preserve the directory, restore a verified backup or treat as suspect |
| **Shared/network volume disconnect or hang** | append/open may block or fail; no HA claim | depends on the filesystem's durability and caching; not established | do not mount state on SMB/NFS/object storage; fail over only after the volume is cleanly detached |
| **Client retry after failover to a different state directory** | new broker accepts it (key unseen) | duplicate delivery possible; no global exactly-once | pin clients to one broker, or use the same journal; do not cross-retry between independent brokers |
| **Maintenance while a writer is active** | no lock; files can be rotated/compacted concurrently | corruption/undefined behavior is possible | stop the writer; the runbook is the only supported procedure |

## 5. Shared-volume boundary

A "shared volume" is only a place a single writer can keep its state. It is not a coordination
primitive in this design.

- **Accepted:** same-host local disk; a block volume that is mounted by one host at a time and
  supports the filesystem operations the journal relies on (atomic rename, exclusive create for
  quota, fsync semantics, directory fsync where the platform provides it).
- **Not accepted:** SMB/NFS, object storage, sync clients, or any volume mounted read/write by
  two brokers. `docs/audit/known-limitations-20261214.md` KL-21 already says the quota lock's
  shared-volume semantics are not probed; the journal has the same problem and is stricter,
  because there is no lock at all.
- **Why a probe is not enough yet:** passing an `O_EXCL`/rename probe would prove a filesystem
  primitive, not a broker single-writer guarantee. Class D/E still need an operator-enforced
  stop and a fencing mechanism before any automatic promotion. That mechanism is P0 out of
  scope.
- **Backup:** copy only while stopped. A shared volume does not give the broker a snapshot API;
  a filesystem snapshot is usable only if it is crash-consistent and verified with
  `transport-spool`.

## 6. Multi-broker boundary

Multiple brokers are allowed only as **independent brokers with disjoint state directories and
pinned traffic**. That topology is not a single logical broker and must not be described as
HA.

- No global dedup: the same envelope retried through broker B after being accepted by broker A
  is accepted again unless B shares A's journal.
- No global replay cache: a nonce seen by A is not known to B.
- No global quota/rate limit: quota state is local or same-host shared-directory only; Shape B
  is not a multi-host counter.
- No global ordering or exactly-once delivery.
- No cross-broker failover: a client must not silently retry a different broker if it needs
  duplicate suppression.
- The routing layer that pins traffic (role, realm, tenant, connection) is outside this
  repository and is not implemented here.

If a deployment needs more throughput than one broker, the safe options are: partition traffic
by an identity that never crosses brokers and accept the loss of global dedup, or keep one
broker per state directory and scale the host/disk. Both are operational choices, not HA.

## 7. Backup and restore

- Stop the broker, copy the whole state directory, verify the copy with `transport-spool`,
  and record the copy time. This is the only restore point for a class C standby.
- Restoring a backup rolls the journal back to the copy. Records accepted after the copy are
  lost; clients that retry them may see `accepted` again (the key is gone from the restored
  journal). This is expected at-least-once behavior, not silent data loss by the broker.
- Restore into a clean directory; do not merge two journals by hand unless you are performing
  the documented downgrade merge (sealed ascending + active) and have verified the result.
- Retention deletions cannot be undone by rollback; see the runbook.

## 8. What would falsify this boundary

These are the checks a later slice must run before changing any claim. None is run here.

1. Start two brokers on one state directory; prove a safe rejection or a documented
   single-writer fence. Today the expected result is undefined behavior, so the test is a
   warning, not an acceptance.
2. Kill -9 after an accepted ack; restart; prove the record and its dedup key survive.
3. Kill -9 between append and ack; retry; prove the retry is `duplicate` or accepted exactly
   once after tail recovery.
4. Copy the state directory while stopped; restore on a clean host; prove the same spool order
   and dedup result.
5. Mount the state directory on a network filesystem; inject a disconnect during append; do
   not claim support until the failure is bounded and verified. Until then, the documented
   answer is "unsupported."
6. Two independent brokers, one envelope retried across them; confirm the duplicate is
   accepted (the negative result that prevents an HA claim).

## 9. P0 non-goals and next slices

- No Redis, database, message queue or external coordination service.
- No leader election, quorum, consensus, lease-based automatic promotion, or split-brain
  prevention.
- No automatic health-check failover, virtual IP, DNS update or client redirection.
- No active/active multi-writer journal.
- No multi-host shared-volume support claim.

M5.2 (HA/retention/DR) may add: a verified cold-standby script with stop/start/verify steps, a
restore drill, a shared-volume capability probe with an explicit "unsupported" result, and
measured RTO/RPO on the test host. It must not add a second writer or a quorum without a new
decision. M5.3 (operations runbooks) turns the procedures above into exercised runbooks.

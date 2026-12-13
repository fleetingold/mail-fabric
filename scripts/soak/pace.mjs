// Fixed-rate pacer.
//
// The pacer hands out one ticket per message; ticket N is due at origin + N/rate.
// Connection workers take the next ticket, sleep until it is due, and then send.
// That makes the aggregate offered rate independent of how many workers exist,
// which is what "client-paced" means here: a closed-loop "send as fast as possible"
// run would measure throughput, not the SLO.
//
// The pacer also owns the pause/barrier protocol used by the restart step: pause,
// wait until every worker is parked and nothing is in flight, restart the broker,
// rebase the schedule so the pause does not turn into a catch-up burst, resume.

import { performance } from "node:perf_hooks";

export function monotonicMs() {
  return performance.now();
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

export async function sleepUntil(dueAt, clock = monotonicMs) {
  for (;;) {
    const remaining = dueAt - clock();
    if (remaining <= 0) return;
    await sleep(remaining);
  }
}

export class Pacer {
  constructor({ planned, rate, connections, origin = 0 }) {
    this.planned = planned;
    this.rate = rate;
    this.intervalMs = 1000 / rate;
    this.connections = connections;
    this.origin = origin;
    this.nextIndex = 0;
    this.paused = false;
    this.stopped = false;
    this.inFlight = 0;
    this.parked = 0;
    this.skipped = 0;
    this.resumedAt = null;
    this.pauseStartedAt = null;
    this.pauseTotalMs = 0;
    this.waiters = [];
  }

  dueAt(index) {
    return this.origin + index * this.intervalMs;
  }

  /** Next ticket, or null when paused or when every planned message was taken. */
  take() {
    if (this.stopped || this.paused) return null;
    if (this.nextIndex >= this.planned) return null;
    const index = this.nextIndex;
    this.nextIndex += 1;
    return { index, dueAt: this.dueAt(index) };
  }

  /** Resolves true when a worker may proceed, false when the run is stopping. */
  async ready() {
    if (this.stopped) return false;
    if (!this.paused) return true;
    this.parked += 1;
    try {
      await new Promise((resolve) => this.waiters.push(resolve));
    } finally {
      this.parked -= 1;
    }
    return !this.stopped;
  }

  pause(now = monotonicMs()) {
    if (this.paused) return;
    this.paused = true;
    this.pauseStartedAt = now;
  }

  /** Resume and shift the schedule so the next ticket is due now. */
  resume(now = monotonicMs()) {
    if (this.pauseStartedAt !== null) {
      this.pauseTotalMs += now - this.pauseStartedAt;
      this.pauseStartedAt = null;
    }
    this.paused = false;
    this.origin = now - this.nextIndex * this.intervalMs;
    this.resumedAt = now;
    const waiters = this.waiters;
    this.waiters = [];
    for (const resolve of waiters) resolve();
  }

  stop() {
    this.stopped = true;
    const waiters = this.waiters;
    this.waiters = [];
    for (const resolve of waiters) resolve();
  }

  enter() {
    this.inFlight += 1;
  }

  leave() {
    this.inFlight -= 1;
  }

  noteSkipped(count = 1) {
    this.skipped += count;
  }

  /** Wait until every live worker is parked and no request is in flight. */
  async barrier({ expectedParked = this.connections, timeoutMs = 30_000, pollMs = 10, clock = monotonicMs } = {}) {
    const deadline = clock() + timeoutMs;
    for (;;) {
      if (this.inFlight === 0 && this.parked >= expectedParked) {
        return { ok: true, parked: this.parked, in_flight: 0 };
      }
      if (clock() > deadline) {
        return { ok: false, parked: this.parked, in_flight: this.inFlight };
      }
      await sleep(pollMs);
    }
  }

  /** True when a ticket held across a pause is too stale to send (counts as skipped). */
  isStale(ticket, now, stallMs) {
    return now - ticket.dueAt > stallMs;
  }
}

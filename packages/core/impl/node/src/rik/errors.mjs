// Shared RIK error type. Kept in its own module so `announce.mjs`,
// `keyring.mjs` and the transport-side peer-grant verifier can share it
// without a module cycle.

export class RikError extends Error {
  constructor(code, reason, message) {
    super(message);
    this.name = "RikError";
    this.code = code;
    this.reason = reason;
  }

  toJSON() {
    return { code: this.code, reason: this.reason, message: this.message };
  }
}

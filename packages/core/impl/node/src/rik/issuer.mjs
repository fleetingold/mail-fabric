// WIP: issuer-side RIK signing for offline grant/revoke bundles.
//
// Reads only a local `registry.json`, a trust file, an explicit RIK seed file
// and an output path. Builds the same `role-grant` / `role-grant-revoke`
// records the inbound verifier already consumes, then signs them and the
// `mf-rik-bundle/1` envelope. No registry mutation, no wire.

export {};

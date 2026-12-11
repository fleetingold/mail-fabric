# Pull request

## Summary

<!-- What changed, and why. Link the issue if there is one. -->

## Scope

<!-- Which area: spec, conformance, Node/Go/Rust implementation, transport, adapter, docs/tooling. -->

## Verification

Commands run and their results (paste the relevant summary lines):

```text
# e.g.
# npm run verify:freeze   -> PASS
# npm run boundary:check  -> PASS
# npm test                -> 0 fail
```

- [ ] `npm run verify:freeze`
- [ ] `npm run lint:spec`
- [ ] `npm run boundary:check` and `npm run boundary:test`
- [ ] `npm run hygiene:check`
- [ ] `npm test`
- [ ] `npm run conformance:node`
- [ ] Go: `go vet ./...`, `go test ./...`, `go build ./...`
- [ ] Rust: `cargo test --locked`, `cargo build --release --locked`
- [ ] New or changed behavior has a test, including a negative/failure path where applicable

## Boundary and security

- [ ] No DSH package imports or dependencies in `packages/core/`, and no core imports of
      `adapters/`.
- [ ] No new access to a live mailbox, role roster, `owner.json`, `.credentials.yaml`,
      DPAPI store or key store.
- [ ] No secrets, tokens, private keys, real personal paths or live evidence paths added.
- [ ] `spec/` is unchanged, or the change is a new owner-approved protocol release with a
      regenerated freeze manifest.
- [ ] No boundary-guard or read-only-adapter exemption was weakened.

## Compatibility

<!-- Breaking change? Protocol/version impact? Adapter impact? Otherwise write "none". -->

## License

- [ ] This contribution is offered under the MIT License (inbound = outbound).

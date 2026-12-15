## Summary

- What changed and why?

## Security Checklist

- [ ] No secrets, API keys, or private hostnames added
- [ ] Any auth, API allowlist, or upstream-validation changes include regression tests

## Verification

- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test` passes
- [ ] `cd ui && npm run build` passes

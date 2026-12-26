# Security Policy (`vex.security`)

## Current Audit Status

`vex-graph/darkvault` (`library/security/`) is **pre-audit** (`EXTERNAL_AUDIT_REQUIRED = true` on every cryptographic and vault class).

- All primitives are verified against official NIST and RFC test vectors (`test/DarkVaultCryptoTest.vex`).
- Formal protocol invariants live in `lean/DarkvaultProofs.lean`, which models protocol state transitions and padding bounds -- not the Vex compiler backend or emitted assembly.
- Until independent external reviewers audit both the `.vex` code and `vexc` AOT machine code, do not rely on this package as the sole protection for high-stakes production secrets.

## Threat Model & Boundaries

- **TLS transport:** Production TLS 1.3 remains on `vex.net.Tls` (OS TLS bridge) until this suite clears external validation and a pure-Vex TLS 1.3 layer is audited.
- **Side-channel scope:** Implementations are written using branchless conditional swaps (`X25519`, `Ed25519`) and constant-time equality (`Sha256.constantTimeEquals`), but emitted native codegen from `vexc` has not yet been externally verified with constant-time analysis tools (such as `dudect` or binary taint analysis).
- **Memory safety & scrubbing:** Secret scratch buffers are overwritten with `Sha256.scrub(...)` before returning; callers remain responsible for scrubbing their own long-lived key slices once no longer needed.
- **Out of scope:** Do not store raw PCI cardholder data or regulated medical records directly with this library; use a compliant tokenized vault/gateway.

## Reporting a Vulnerability

If you discover a cryptographic flaw, timing leak, bounds bypass, or codegen issue affecting `vex-graph/darkvault` (`library/security/`):

1. Do **not** post exploit details publicly if the issue affects live downstream software.
2. Report privately to the repository maintainers via GitHub Security Advisories (or open a draft PR / issue clearly tagged `[security]` if the finding is limited to pre-audit code).
3. Include a minimal reproducing `.vex` test case (ideally fitting inside `test/DarkVaultCryptoTest.vex`) and specify the target architecture (`macos-arm64`, `macos-x86_64`, `linux-x86_64`, `windows-x86_64`).

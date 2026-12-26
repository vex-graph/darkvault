# vex.security (darkvault)

Pure-Vex cryptography, authenticated framing, keyslot management, OTP, and entropy harvesting library (`vex-graph/darkvault`, mounted at `library/security/` in `~vexlang`), mirroring the C23 `darkvault` architecture with zero C shims.

```sh
python3 tools/vexlang lint $(find library/security -name '*.vex' | sort)
language/build/vexc run -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex
language/build/vexc check --target=linux-x86_64 -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex
```

## Documentation

- [SPECS.md](SPECS.md) -- normative primitive parameters, domain labels, and binary wire layouts (`VF` / `VK` / rolling OTP)
- [CONTRIBUTING.md](CONTRIBUTING.md) -- PR checklist, audit sign-off rules, and coding invariants
- [SECURITY.md](SECURITY.md) -- threat model, audit status, and vulnerability disclosure policy
- [lean/DarkvaultProofs.lean](lean/DarkvaultProofs.lean) -- formal Lean 4 protocol & padding invariant proofs

## Status: External Validation Required

Every cryptographic and vault class in this directory ships with `#final bool EXTERNAL_AUDIT_REQUIRED = true`. The code passes NIST/RFC test vectors (`test/DarkVaultCryptoTest.vex`, 80 assertions), but it has **not** been independently audited by an external security reviewer.

Only the repository maintainer flips `EXTERNAL_AUDIT_REQUIRED` to `false` for a class after reviewing external validation PRs and audit evidence. Contributors should leave `EXTERNAL_AUDIT_REQUIRED` untouched in PRs.

## How to Contribute / Submit External Validation PRs

Pull requests from external security researchers, cryptographers, and reviewers are welcome. When reviewing or opening a PR against `vex-graph/darkvault` (`library/security/`), focus on:

1. **Constant-time behavior and emitted machine code** -- verify that `Sha256.constantTimeEquals`, `X25519` Montgomery ladder swaps, `Ed25519` scalar multiplication / `feCswap`, `ChaCha20Poly1305` tag verification, and `VexBurnBook.consume` do not introduce secret-dependent branches or memory accesses in `vexc` native AOT output (`arm64` / `x86_64`).
2. **Edge-case and adversarial test vectors** -- PRs adding Project Wycheproof vectors, non-canonical curve encodings, low-order points, malformed `VexFrame` / `VexKeyslotTable` headers, or boundary-length inputs to `test/DarkVaultCryptoTest.vex` are high-value.
3. **Secret scrubbing** -- verify `Sha256.scrub` is not dead-store eliminated by the compiler on temporary keys, PRKs, nonces, and plaintext buffers.
4. **Protocol and wire compatibility** -- `VexFrame`, `VexKeyslotTable`, and `VexOtp` are designed to match C23 `darkvault/custom/` wire formats (`VF` frame header, `VK` keyslot header, `"darkvault.otp.rolling.v1"` BLAKE2b OTP). Flag any divergence.
5. **Submitting an audit report** -- include the audited class(es), commit hash, checklist findings, and any new test vectors in your PR description, keep `vexlang lint` clean, and leave `EXTERNAL_AUDIT_REQUIRED` unchanged (only the repository maintainer flips it after review).

### PR Verification Checklist

Before opening a PR, run:

- `python3 tools/vexlang lint $(find library/security -name '*.vex' | sort)`
- `language/build/vexc run -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex`
- `language/build/vexc check --target=macos-x86_64` / `linux-x86_64` / `windows-x86_64` on `library/security/test/DarkVaultCryptoTest.vex`

## Package Map

| Package | Class | Owns | Spec / Reference | Audit Flag |
| --- | --- | --- | --- | --- |
| `vex.security` | `DarkVaultCrypto` | Umbrella facade forwarding to all primitives | -- | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security` | `DarkVault`, `SecureThread` | Process/thread hardening wrappers | -- | Platform wrapper |
| `vex.security.hash` | `Sha256` | SHA-256, `constantTimeEquals`, `scrub` | FIPS 180-4 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.hash` | `Blake2b` | Unkeyed and keyed BLAKE2b (1..64 bytes) | RFC 7693 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.kdf` | `Hkdf` | HKDF-SHA256 `extract`, `expand`, `derive` | RFC 5869 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.kdf` | `Argon2id` | Memory-hard Argon2id (`0x13`, type `2`) | RFC 9106 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.aead` | `ChaCha20Poly1305` | Authenticated encryption (`encrypt`, `decrypt`) | RFC 8439 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.kx` | `X25519` | Curve25519 ECDH + zero-point rejection | RFC 7748 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.sign` | `Ed25519` | Ed25519 sign/verify + internal SHA-512 + `S < L` | RFC 8032 | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.vault` | `VexFrame` | Fixed-bucket and Padme length-hiding AEAD frames | `darkvault/vex_frame.c` | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.vault` | `VexKeyslotTable` | Multi-slot vault header (`activeCount >= 1`) | `darkvault/vex_keyslot.c` | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.vault` | `VexOtp` | Keyed BLAKE2b rolling OTP with replay floor | `darkvault/vex_otp.c` | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.vault` | `VexBurnBook` | Single-use 32-byte burned key book | `darkvault/vex_otp.c` | `EXTERNAL_AUDIT_REQUIRED = true` |
| `vex.security.random` | `SecureRandom` | OS CSPRNG (`arc4random_buf` / `getrandom` / `BCryptGenRandom`) | `vex.lang.System` | OS-backed |
| `vex.security.random` | `EntropyHarvest` | OS CSPRNG floor + jitter + BLAKE2b + optional Argon2id | `darkvault/vex_entropy_harvest.c` | `EXTERNAL_AUDIT_REQUIRED = true` |

## Design Invariants (Do Not Break in PRs)

- **No public raw unauthenticated primitives.** Raw ChaCha20, Poly1305, and HMAC-SHA256 stay `private` inside `ChaCha20Poly1305` and `Hkdf` so callers cannot emit unauthenticated ciphertext.
- **Last-slot protection.** `VexKeyslotTable.revoke` always refuses when `activeCount <= 1`.
- **Fail-closed CSPRNG floor.** `EntropyHarvest` refuses to derive keys if `SecureRandom.fillBytes` fails; jitter and host telemetry only add defense-in-depth on top of OS entropy.
- **Zero C shims.** All modules under `library/security/` are 100% pure Vex and compile across macOS, Linux, and Windows via `vex.lang.System`.
- **32-bit register masking.** On native AOT backends, `u32` values live in 64-bit registers; keep `& 0xffffffff` masks and `x ^ 0xffffffff` (instead of `~x`) on 32-bit crypto arithmetic.

## Future Work

- Project Wycheproof adversarial test suite for `ChaCha20Poly1305`, `X25519`, `Ed25519`, and `Hkdf`.
- Pure-Vex TLS 1.3 handshake and record layer (once primitives clear external validation).
- Hybrid post-quantum key exchange (ML-KEM + X25519) and Elligator 2 / CPace PAKE.

## Scope and Limitations

- **TLS transport:** Production TLS currently stays on `vex.net.Tls` (OS TLS bridge) until this package completes external validation and a pure-Vex TLS 1.3 implementation is audited.
- **PCI / regulated data:** Do not use this package to store raw PCI cardholder data; keep payment processing tokenized through a compliant gateway.

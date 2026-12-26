# Contributing & External Validation Guide

`vex.security` (`darkvault`) is a pure-Vex cryptography and vault library. Every cryptographic class currently carries `#final bool EXTERNAL_AUDIT_REQUIRED = true` until an independent external reviewer audits the implementation and signs off via pull request.

## What PRs Are Welcome

1. **External cryptographic audits & code reviews** -- reviewing a single class or subpackage for algorithmic correctness, constant-time execution, compiler codegen pitfalls, and secret-scrubbing guarantees.
2. **Adversarial & Wycheproof test vectors** -- expanding `test/DarkVaultCryptoTest.vex` with Project Wycheproof cases, edge-case inputs, malformed wire headers, low-order points, and non-canonical signatures.
3. **Hardening & bug fixes** -- eliminating timing leaks, fixing bounds or overflow edge cases, or tightening Doctor `[PROOF]` invariants.
4. **Formal proofs** -- extending `lean/DarkvaultProofs.lean` (for example, `GF(2^255 - 19)` limb-bound proofs or protocol state transitions).
5. **New standardized primitives** -- standardized RFC / NIST constructions (for example, FIPS 203 ML-KEM or RFC 9380 / Elligator 2 / CPace) with full official test vectors and `EXTERNAL_AUDIT_REQUIRED = true`.

Custom unstandardized ciphers for production encryption are out of scope.

## Hard Rules (Every PR Must Preserve)

- **Zero C shims.** All code in `darkvault` (`library/security/`) must be 100% pure Vex using `vex.lang.System` for OS CSPRNG and clocks.
- **No public raw unauthenticated primitives.** Raw ChaCha20, Poly1305, and HMAC-SHA256 stay `private` inside `ChaCha20Poly1305` and `Hkdf`.
- **Keep `activeCount >= 1` in `VexKeyslotTable`.** Never allow `revoke` to drop a vault to zero active slots.
- **Fail closed on OS CSPRNG failure.** `SecureRandom` and `EntropyHarvest` must never silently fall back to timestamps or non-cryptographic RNGs.
- **Mask 32-bit crypto ops explicitly.** On `vexc` native AOT backends, `u32` values live in 64-bit registers. Always mask 32-bit additions/rotations/shifts with `& 0xffffffff` and use `x ^ 0xffffffff` instead of `~x` on `u32` operands.
- **Scrub secrets before returning.** Wipe temporary keys, PRKs, nonces, expanded seeds, and plaintext scratch buffers with `Sha256.scrub(...)`.
- **Style & docs.** Every `.vex` file must include the Apache-2.0 WITH LLVM-exception SPDX header, strict `vex.*` imports, class/method Javadoc with `Example:`, ASCII-only text (`--`, no em-dashes), and zero `//` comments.

## AI-Assisted Contributions

AI-assisted pull requests are welcome, **not** banned -- as long as they are not drive-by slop. An LLM can help explore, draft vectors, or inspect assembly, but a human contributor must actually witness, understand, and verify the work.

Every AI-assisted PR must include proof that you personally went through the bug or audit yourself:

1. **Disclosure** -- note that AI tools assisted and which parts you reviewed line by line.
2. **Witnessed reproduction** -- include the concrete failing test vector, compiler/Doctor diagnostic, or native disassembly (`arm64` / `x86_64`) that you observed before the change, alongside the verified passing run after.
3. **Plain-spoken explanation** -- explain in your own words why the issue happened, why the change fixes it without breaking constant-time execution or secret scrubbing, and what edge cases you tested.
4. **No AI-only audit sign-offs** -- an AI-generated audit summary does not count as external cryptographic validation, and contributors must never flip `EXTERNAL_AUDIT_REQUIRED` themselves.

Unverified copy-paste PRs or PRs whose author cannot explain their own diff will be closed.

## Audit Sign-Off Process (`EXTERNAL_AUDIT_REQUIRED`)

External reviewers and contributors should **not** modify `EXTERNAL_AUDIT_REQUIRED` in their pull requests. Only the repository maintainer flips `EXTERNAL_AUDIT_REQUIRED` from `true` to `false` on a specific class, after reviewing and merging external validation evidence that includes:

1. **Scope statement** -- exact class(es) and commit hash reviewed.
2. **Checklist evidence** -- notes confirming:
   - RFC / FIPS algorithm conformance against `SPECS.md`.
   - Constant-time review of both `.vex` source and emitted native AOT instructions (`arm64` and `x86_64`) for secret-dependent branches and table lookups.
   - Verification that secret-scrubbing stores are not dead-store eliminated.
   - Added adversarial / Wycheproof test vectors passing in `test/DarkVaultCryptoTest.vex`.
3. **Clean verification run** -- all commands below exit `0` with zero failures.

## Required Local Checks

Run these commands from the `~vexlang` workspace root before opening a PR:

```sh
python3 tools/vexlang lint $(find library/security -name '*.vex' | sort)
language/build/vexc run -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex
language/build/vexc check --target=macos-x86_64 -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex
language/build/vexc check --target=linux-x86_64 -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex
language/build/vexc check --target=windows-x86_64 -L library/core -L library/security library/security/test/DarkVaultCryptoTest.vex
```

If you edit `lean/DarkvaultProofs.lean`, also run:

```sh
lean library/security/lean/DarkvaultProofs.lean
```

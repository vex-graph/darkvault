# vex.security Specifications (`SPECS.md`)

Normative algorithm, domain-separation, and binary wire specifications for `vex-graph/darkvault` (`library/security/`). Every wire format below is byte-for-byte compatible with C23 `darkvault` (`~v/worktree/vex/security`).

## 1. Primitive Specifications

| Class | Standard | Sizes (bytes) | Required Security Checks |
| --- | --- | --- | --- |
| `vex.security.hash.Sha256` | NIST FIPS 180-4 | digest: `32`, block: `64` | `constantTimeEquals` accumulates XOR across all bytes without early exit |
| `vex.security.hash.Blake2b` | RFC 7693 | digest: `1..64`, key: `0..64`, block: `128` | Supports empty input, unkeyed (`keyLen == 0`), and keyed (`1..64`) MACs |
| `vex.security.kdf.Hkdf` | RFC 5869 (SHA-256) | PRK: `32`, OKM: `0..8160` | Raw HMAC-SHA256 is `private`; empty salt defaults to 32 zero bytes |
| `vex.security.kdf.Argon2id` | RFC 9106 (v`0x13`, type `2`) | salt: `>= 8`, tag: `4..1024`, block: `1024` | Requires `memoryKiB >= 8 * lanes`, `lanes >= 1`, `passes >= 1`, `password.len >= 1`; wipes all memory blocks |
| `vex.security.aead.ChaCha20Poly1305` | RFC 8439 | key: `32`, nonce: `12`, tag: `16` | Counter `0` derives one-time Poly1305 key; counter `1+` encrypts; decrypt verifies tag in constant time before writing plaintext and zeroes `outPlaintext` on failure |
| `vex.security.kx.X25519` | RFC 7748 | secret: `32`, public: `32`, shared: `32` | Scalar clamping (`s[0] &= 248`, `s[31] = (s[31] & 127) | 64`); rejects all-zero shared secret output |
| `vex.security.sign.Ed25519` | RFC 8032 (PureEdDSA) | seed: `32`, pub: `32`, sig: `64` | Internal 3-span FIPS 180-4 SHA-512; strict canonical scalar check `S < L` during `verify` |
| `vex.security.random.SecureRandom` | Host OS CSPRNG | arbitrary | Delegates via `vex.lang.System` (`arc4random_buf` / `getrandom` / `BCryptGenRandom`); rejection sampling for `nextRange` |

## 2. `VexFrame` Binary Wire Format (`vex.security.vault.VexFrame`)

A sealed `VexFrame` hides payload length behind either fixed buckets (`PAD_FIXED = 1`, default 1024 bytes) or Padme logarithmic buckets (`PAD_PADME = 2`, overhead <= 12%, minimum floor `MIN_BUCKET = 64`).

### Wire Layout

```text
Offset  Length       Field
0       2            Magic: 0x56 0x46 ("VF")
2       1            Version: 0x01
3       1            Suite ID: 0x01 (ChaCha20-Poly1305)
4       1            Padding mode: 0x01 (PAD_FIXED) or 0x02 (PAD_PADME)
5       3            Reserved: 0x00 0x00 0x00
8       12           OS-random AEAD nonce (SecureRandom)
20      paddedLen    AEAD ciphertext of inner plaintext block
20+P    16           Poly1305 authentication tag
```

### Inner Plaintext Layout (Encrypted)

```text
Offset  Length                  Field
0       4                       Little-endian u32 real payload length (L <= 16 MiB)
4       L                       Raw plaintext payload bytes
4+L     paddedLen - (4 + L)     Random padding bytes (SecureRandom)
```

### Associated Data Binding

ChaCha20-Poly1305 AAD is `header[0..20] || callerAad`, binding magic, version, suite, padding mode, reserved bytes, nonce, and caller AAD into the tag. On tag mismatch or invalid `realLen`, `open` scrubs `outPlaintext` and returns `-1`.

## 3. `VexKeyslotTable` Binary Header & KDF (`vex.security.vault.VexKeyslotTable`)

Wraps one 32-byte OS-random master key across `1..8` independent slots (`KIND_DEVICE_ENCLAVE = 1`, `KIND_HARDWARE_TOKEN = 2`, `KIND_BURN_RECOVERY = 3`).

### Invariants

- Once initialized, `1 <= activeCount <= 8`.
- `revoke(slotId)` always returns `false` if `activeCount <= 1`.
- Revoked slot bytes (salt, nonce, wrapped master, tag) are scrubbed to zero.

### Key Wrapping & Domain Separation

- Per-slot KEK: `HKDF-SHA256(salt = slot.salt[16], ikm = wrappingKey[32], info = "darkvault.keyslot.wrap.v1", len = 32)`.
- Per-slot AEAD AAD (5 bytes): `le32(slotId) || u8(kind)`.
- Subsystem subkey (`deriveKey`): `HKDF-SHA256(salt = "darkvault.domain.v1", ikm = masterKey[32], info = domainLabel, len = 32)`.

### Encoded Header Layout (`ENCODED_HDR = 12`, `ENCODED_SLOT = 82`, `ENCODED_MAX = 668`)

```text
Header (12 bytes):
  0..2   Magic: 0x56 0x4b ("VK")
  2      Version: 0x01
  3      activeCount (1..8)
  4..8   nextSlotId (little-endian u32)
  8..12  Reserved (0x00000000)

Repeated activeCount times (82 bytes per active slot):
  0..4   slotId (little-endian u32, non-zero)
  4      kind (1, 2, or 3)
  5      activeFlag (must be 1)
  6..22  salt (16 bytes)
  22..34 nonce (12 bytes)
  34..66 wrappedMaster (32 bytes)
  66..82 tag (16 bytes)
```

## 4. `VexOtp` & `VexBurnBook` (`vex.security.vault`)

- **Rolling OTP (`VexOtp`):**
  - Input message (32 bytes): `"darkvault.otp.rolling.v1"` (24 ASCII bytes) `|| be64(step)`.
  - MAC: `Blake2b.keyed(secret[32], msg[32], 32)`.
  - Dynamic truncation: `offset = mac[31] & 0x0f`, 31-bit big-endian integer from `mac[offset .. offset + 4]` (top bit masked with `0x7f`), reduced modulo `10^digits` (`digits` in `6..9`, default `8`).
  - Replay floor: rejects any step `<= lastAcceptedStep` once `hasAccepted == true`.
- **Burn Book (`VexBurnBook`):**
  - Up to `16` single-use 32-byte OS-random keys.
  - `consume(candidate)` checks all allocated unburned slots with `Sha256.constantTimeEquals`, scrubs the matched slot to zero, marks `burned = 1`, and decrements `remainingCount`.

## 5. `EntropyHarvest` (`vex.security.random.EntropyHarvest`)

- Mandatory floor: draws 32 bytes from `SecureRandom.fillBytes`; fails closed (`false`) if OS CSPRNG fails.
- Additional defense-in-depth inputs: `System.pid()`, `System.cpuCount()`, `System.pageSize()`, `System.monotonicNanos()`, `System.wallClockNanos()`, `System.currentTimeMillis()`, `SecureRandom.nextU64()`, `jitterRounds` (`8..4096`) timing deltas over a 64-word permutation scratchpad, plus optional `domain` and `seasoning`.
- Mixing: `seed64 = Blake2b.digest(pool, 64)`.
- Output (`16..64` bytes):
  - Fast mode (`deriveFast`): `Blake2b.digest(seed64, outKey.len)`.
  - Heavy mode (`deriveHeavy`): `Argon2id.derive(memKiB, passes, lanes, pass=seed64[0..32], salt=seed64[32..64], secret="", ad=domain, outKey)`.
- Scrubs `osFloor`, `pool`, `scratch`, and `seed64` before returning.

# AESCryptoManager data format, version 1

Everything `CryptoManager` produces uses this format. It is a permanent contract: data written today must
decrypt with every future version of the library. Any change gets a new version number. The tests in
`tests/AESCryptoManager.Tests/FormatTests.cs` rebuild payloads from this document and pin exact
bytes, so code and spec can't drift apart.

All algorithms are standard: AES-256-GCM with a 12-byte nonce and a 16-byte tag (NIST SP 800-38D),
and HKDF with SHA-256 (RFC 5869). Both backends (`System.Security.Cryptography` on .NET 11,
BouncyCastle on Unity) produce identical bytes.

## Header (6 bytes, every payload)

| Offset | Size | Value |
|---|---|---|
| 0 | 4 | ASCII `AESC` (`41 45 53 43`) |
| 4 | 1 | Format version: `01` |
| 5 | 1 | Payload kind: `01` message, `02` stream, `03` typed value |

A reader rejects any other magic, version or kind, and any kind other than the one the caller asked for
(for example, `DecryptInt32` on a message payload).

## Messages and typed values (kinds 1 and 3)

```
header (6) | nonce (12) | ciphertext (n) | tag (16)        total: n + 34 bytes
```

- `nonce`: 12 fresh random bytes per message from a cryptographically secure generator. The API never
  accepts a nonce from the caller.
- AES-GCM associated data: the 6 header bytes followed by the caller's optional associated data. The
  caller's associated data is not stored; decryption must supply the same bytes.
- One key can encrypt at most 2^32 messages (the NIST limit for random 96-bit nonces).

**Kind 1 (message)**: the plaintext is the caller's bytes, or the UTF-8 encoding of the caller's text.

**Kind 3 (typed value)**: the plaintext is a 1-byte type tag followed by the value, little-endian:

| Tag | Type | Value bytes |
|---|---|---|
| `01` | `int` | 4: two's complement |
| `02` | `long` | 8: two's complement |
| `03` | `double` | 8: IEEE 754 bits |
| `04` | `decimal` | 16: the four ints of `decimal.GetBits` (lo, mid, hi, flags) |
| `05` | `bool` | 1: `00` false, `01` true (anything else is rejected) |
| `06` | `char` | 2: the UTF-16 code unit |
| `07` | `byte` | 1 |
| `08` | `DateTime` | 9: Ticks (8), then Kind (1: `00` Unspecified, `01` Utc, `02` Local) |
| `09` | `byte[]` | any length: the bytes |

A value whose tag or length doesn't match the requested type is rejected like any other decryption failure.

## Streams and files (kind 2)

The same construction as Google Tink's AES-GCM-HKDF streaming AEAD.

```
header (45) = "AESC" | 01 | 02 | salt (32) | nonce prefix (7)
then one or more chunks: ciphertext (up to 65,536) | tag (16)
```

- `salt` and `nonce prefix`: fresh random bytes per stream.
- Chunk key: `HKDF-SHA256(ikm: key, salt: salt, info: the first 6 header bytes)`, 32 bytes. Every
  stream therefore has its own key, and streams don't count toward the per-key message limit.
- Chunk `i` (counting from 0) is AES-256-GCM under the chunk key with no associated data and the nonce
  `nonce prefix (7) | i as uint32 big-endian (4) | last (1)`, where `last` is `01` for the final chunk
  and `00` for every other chunk.
- Every chunk except the last holds exactly 65,536 bytes of plaintext. The last holds 0 to 65,536 bytes.
  An empty stream is the header plus one empty last chunk (61 bytes). A stream of exactly 65,536 bytes is
  one full chunk flagged as last.
- Encrypted size: `45 + n + 16 * max(1, ceil(n / 65,536))`.

Because of the flag and the counter, a reader detects truncation (even at a chunk boundary), extra data,
reordered chunks and chunks copied from another stream. A reader releases a chunk's plaintext only after
its tag verifies, but it can only detect a missing end after earlier chunks have been released;
`DecryptFile` therefore writes to a temporary file and keeps it only if the whole stream verifies.

## Errors

Every failure to decrypt (wrong key, wrong associated data, tampered, truncated, wrong kind or type, or not
this format) raises `CryptographicException` with the message `The data could not be decrypted.`, so a
failure reveals nothing about its cause.

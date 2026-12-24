## 0.1.3

- Upgrade to `age` 0.13 and `rust-embed` 8.14.
- Support native hybrid post-quantum keys (`Rage.generatePq()`, `KeyPair`, `age1pq1…` / `AGE-SECRET-KEY-PQ-1…`) across `recipientOf`, `encryptToRecipients`, `decryptWithIdentities`, and streaming file APIs while preserving backward compatibility for classic X25519 keys.

## 0.1.2

- Reproducible builds: `age` 0.12, whose `fl!` macro emits its arguments in source order rather than a `HashMap`'s, which reordered the library's code from one build to the next.
- An excessive-work error says so without overflowing: age's own message subtracted the work factor this machine was measured at, larger than a file's on a fast one.

## 0.1.1

- Reproducible builds: the library no longer records the Cargo home or package path, nor the unpack time of the files `age` embeds.

## 0.1.0

- age encryption through the Rust `age` crate 0.11: passphrases (scrypt), X25519 keys, ASCII armor, file-to-file streaming.
- Plain C ABI and `dart:ffi` (native assets through `native_toolchain_rust`); calls run in a short-lived isolate.
- Typed errors (`RageError.kind`): wrong passphrase, no matching keys, excessive work, invalid format, corrupt, invalid key, invalid argument, IO, internal.

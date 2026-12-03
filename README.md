#  cryptonic

Abstraction to crypto Library based on my crypto-textbook learning experiment

> **Status:** grown out of a learning project and **not independently audited**.
> Pre-1.0: the API may still change between minor versions.

## Install

```
go get go-mw.de/pkg/cryptonic
```

```go
import "go-mw.de/pkg/cryptonic"
```

`go-mw.de/pkg/cryptonic` is a vanity import path. The meta tags that point the Go
toolchain at this repository are served by the
[appengine](https://github.com/go-mw-de/appengine) project, so the import path stays
stable even if the code moves to another host. The previous paths
`github.com/go-mw-de/cryptonic` and `gitlab.com/go-mw-de/cryptonic` are no longer
importable; update your imports and run `go mod tidy`.

## Usage

### Password storage

```go
// New code: self-describing Argon2id (PHC) string, the only value to store.
hash, err := cryptonic.HashPassword(password)
...
ok, needsRehash, err := cryptonic.VerifyPassword(password, hash)
// ok == false with err == nil: wrong password; err != nil: malformed hash.
// needsRehash: stored with weaker parameters, store a fresh HashPassword().
```

`PWHash(pass, salt)` / `PWCheck(pass, hash, salt)` are the original PBKDF2-HMAC-SHA256
(100000 rounds) functions. Their output format is frozen and pinned by a test, so
stored hashes stay valid. Use `IsPasswordHash(s)` to tell the two formats apart when
both exist in one database.

### Symmetric encryption

`Seal(plaintext, secret)` / `Open(ciphertext, secret)` use XChaCha20-Poly1305 with a key
derived from `secret` (PBKDF2, **fixed salt**). `secret` must be a random, high-entropy
shared key, not a human chosen password.

### RSA

`AsymmetricEncrypt`/`Decrypt` (OAEP), `AsymmetricSign`/`Verify` (PSS over SHA-256) and
passphrase protected key files (`RSAWriteKeyPair`, `RSAReadKeyPair`; the private key is
encrypted with Argon2id and written with mode 0600).

All functions return errors; nothing in the library exits the process or panics on bad
input.

## Upgrading from v0.2

Breaking changes: functions return `error`; `AsymmetricSign` returns the bare signature
(no hash prefix) and `AsymmetricVerify` now checks the message (it used to accept any);
`AsymmetricSignWithHash`/`VerifyWithHash` and the unimplemented `AsymmetricSeal`/`Open`
are gone; spelling fixes (`pkbdf2`->`pbkdf2`, `Chiper`->`Cipher`, `RSADencrypt`->
`RSADecrypt`, `RSAWriteEncryptedPricvateKey`->`RSAWriteEncryptedPrivateKey`,
`RSARenGenPubKey`->`RSARegenPubKey`); `CHIPERTYPE`/`KDFTYPE` replaced by typed constants.
Existing key files (`"Chiper"`, `"pkbdf2"`) are still readable, and existing `PWHash`
values and `Seal` ciphertexts stay valid.

## Releasing

Push a `vMAJOR.MINOR.PATCH` tag. A workflow then asks `proxy.golang.org` for that
version, so it is cached while go-mw.de is known to be healthy — a module version
in the proxy is served without ever contacting go-mw.de again, which is what keeps
an outage of the vanity handler from blocking builds. If the job fails, go-mw.de
is not serving the meta tags; see `docs/vanity-imports.md` in the
[appengine](https://github.com/go-mw-de/appengine) repository for the recovery
procedure.

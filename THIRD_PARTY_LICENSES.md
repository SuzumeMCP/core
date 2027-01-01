# Third-Party Licenses

SuzumeMCP/server is licensed under **Apache-2.0** (see `LICENSE`).

This file lists the third-party Go modules and embedded components that are
compiled into the `suzumemcp` binary, with their licenses and copyright
holders. Every license below is compatible with Apache-2.0 (MIT, BSD-3-Clause,
Apache-2.0, Public Domain); no copyleft (GPL/AGPL/LGPL/SSPL) dependency is used.

> NOTE: `NOTICE` is intentionally left unchanged in PR-03 (task scope). A
> follow-up should add a pointer from `NOTICE` to this file.

## Go module dependencies

Added by PR-03 (`go.mod`):

| Module | Version | License | Copyright / notes |
| --- | --- | --- | --- |
| modernc.org/sqlite | v1.64.0 | BSD-3-Clause | Copyright (c) 2017 The Sqlite Authors. Pure-Go SQLite driver (CGO-free). Ships `LICENSE-SQLITE` (public domain) and `LICENSE-SQLITE_VEC` (MIT, linked only when `modernc.org/sqlite/vec` is imported; this repository does not import it). |
| modernc.org/libc | v1.80.1 | BSD-3-Clause | Copyright (c) 2017 The Libc Authors. Contains transpiled musl libc (MIT, Copyright (c) 2005-2020 Rich Felker et al.), Go runtime code (BSD-3-Clause, The Go Authors), go-netdb (MIT) and NixOS/nixpkgs (MIT) notices in its `LICENSE-3RD-PARTY.md`. |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause | Copyright (c) 2014 The mathutil Authors (including the mersenne package). |
| modernc.org/memory | v1.12.1 | BSD-3-Clause | Copyright (c) 2017 The Memory Authors. Includes Go-derived code (BSD-3-Clause, The Go Authors). |
| golang.org/x/sys | v0.49.0 | BSD-3-Clause | Copyright 2009 The Go Authors. |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | Copyright (c) 2009,2014 Google Inc. |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause | Copyright (c) 2012 The Go Authors. |
| github.com/dustin/go-humanize | v1.1.0 | MIT | Copyright (c) 2005-2008 Dustin Sallings. |
| github.com/mattn/go-isatty | v0.0.24 | MIT | Copyright (c) Yasuhiro MATSUMOTO. |
| github.com/ncruces/go-strftime | v1.1.0 | MIT | Copyright (c) 2022 Nuno Cruces. |

All of the above except `modernc.org/sqlite` are indirect dependencies pulled
in by the driver. The full license texts ship inside each module in the Go
module cache and in `modernc.org/sqlite/LICENSE-3RD-PARTY.md` and
`modernc.org/libc/LICENSE-3RD-PARTY.md`.

Added by PR-07 (`go.mod`, Console WebAuthn verification):

| Module | Version | License | Copyright / notes |
| --- | --- | --- | --- |
| github.com/go-webauthn/webauthn | v0.13.4 | BSD-3-Clause | Copyright (c) 2017 Duo Security, Inc.; Copyright (c) 2021-2022 github.com/go-webauthn/webauthn authors. Used for WebAuthn registration/assertion parsing and verification (`userVerification: required`). |
| github.com/go-webauthn/x | v0.1.23 | BSD-3-Clause | Copyright (c) 2021-2023 github.com/go-webauthn authors. Indirect (webauthn metadata/revocation helpers). |
| github.com/fxamacker/cbor/v2 | v2.9.0 | MIT | Copyright (c) 2019-present Faye Amacker. Indirect (WebAuthn CBOR/COSE decoding). |
| github.com/golang-jwt/jwt/v5 | v5.2.3 | MIT | Copyright (c) 2012 Dave Grijalva; Copyright (c) 2021 golang-jwt maintainers. Indirect (WebAuthn metadata payloads). |
| github.com/google/go-tpm | v0.9.5 | Apache-2.0 | Copyright The go-tpm Authors. Indirect (TPM attestation verification tables imported by go-webauthn/protocol). |
| github.com/mitchellh/mapstructure | v1.5.0 | MIT | Copyright (c) 2013 Mitchell Hashimoto. Indirect. |
| github.com/x448/float16 | v0.8.4 | MIT | Copyright (c) 2019 Montgomery Edwards and Faye Amacker. Indirect (CBOR float16). |
| golang.org/x/crypto | v0.40.0 | BSD-3-Clause | Copyright 2009 The Go Authors. Indirect. |

The full license texts ship inside each module in the Go module cache. All of
the above are Apache-2.0 compatible; none is copyleft.

## Components embedded in modernc.org/sqlite

| Component | Version | License | Notes |
| --- | --- | --- | --- |
| SQLite | 3.54.1 | Public Domain | SQLite amalgamation translated to Go; `LICENSE-SQLITE`. |
| musl libc | — | MIT | Reached through modernc.org/libc. |
| sqlite-vec | v0.1.9 | MIT | Linked only if `modernc.org/sqlite/vec` is imported (not used here). |

## Standard library

The Go standard library (including `crypto/ecdh`, `crypto/ecdsa`,
`crypto/ed25519`, `crypto/aes`, `crypto/cipher`, `crypto/hpke` in later PRs) is
BSD-3-Clause, Copyright 2009 The Go Authors.

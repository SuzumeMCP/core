<p align="center">
  <img src="https://raw.githubusercontent.com/SuzumeMCP/.github/main/assets/suzumemcp-banner.png" width="100%" alt="SuzumeMCP" />
</p>

# server

<p align="center"><b>💎 server — SuzumeMCP Server: Go engine, four Profiles, and authoritative specifications</b></p>

<p align="center">
  <a href="https://suzumemcp.dttjp.com">🌐 Official site</a> ・
  <a href="https://github.com/SuzumeMCP">♡ GitHub Organization</a> ・
  <a href="https://github.com/SuzumeMCP/suzumemcp/releases">🎁 Releases</a> ・
  <a href="https://github.com/SuzumeMCP/nodes">🧩 Nodes</a> ・
  <a href="https://github.com/SuzumeMCP/consoles">🖥️ Consoles</a>
</p>

<p align="center">
  <b>English</b> ・ <a href="README.ja.md">日本語</a>
</p>

> 💎 **server** is the repository for **SuzumeMCP Server** — the Go engine that accepts MCP connections, mediates Nodes over the outbound-only Suzume Node Protocol (`v0.2.0`), and serves the four standard Profiles. The design, OAuth, API, error-catalog, and Profile specifications live in [`docs/`](docs/).

## ✨ What server provides

- 🧠 **One engine, thin entrances** — domain logic (OAuth, principals, layered guardrails, CAS, mail, board, event `seq`, node mediation, audit log) lives once in the Server engine; `/mcp`, `/node/v0`, `/console/v0`, `/api/v0`, `/f`, and `/dav` are thin adapters on top of it.
- 🪪 **OAuth 2.0 & Opaque tokens** — all access and refresh tokens are opaque (CSPRNG 256-bit, hashed in the database); audience separation follows RFC 8707 `resource`; refresh-token reuse immediately revokes the whole token family.
- 🔐 **Passwordless administration** — WebAuthn / Passkey first, TOTP fallback, and ECDSA P-256 device keys (DPoP `ES256` / RFC 9421 `tag: "suzume-console"`); sensitive actions require a single-use `reauth` bound to the target.
- 🧩 **Four mandatory Profiles** — MCP, Console, API, and Board, each with its own manifest and error catalog under `/.well-known/suzume-mcp` and `/profiles/{id}/`.
- ⚠️ **Unified error catalog** — 146 structured error codes across six namespaces (`NP` 55, `SV` 58, `MC` 8, `CO` 14, `AP` 5, `BO` 6), all in the `XX_XXX000` format.
- 🛟 **Layered safety** — evaluation order is `disabled` / `stops` / `signs` ＞ `guardrails` ＞ `grants` ＞ default deny; emergency stops and kill switches apply immediately.

## 🧭 Profiles

| Profile | Base path | Purpose | Authentication |
| :--- | :--- | :--- | :--- |
| **MCP Profile** | `/mcp` | JSON-RPC 2.0 for AI assistants (`2026-07-28` stateless, compatible with `2025-11-25` / `2025-06-18` / `2025-03-26`) | OAuth 2.0 Opaque Bearer / DPoP (`aud=mcp`) + static Bearer |
| **Console Profile** | `/console/v0` | Console API and SSE for console-web / console-cli (and future native apps); clients check `api_version` / `features` via `GET /api/v0/meta` on connect | Passwordless console sessions (`session_cookie_csrf`, `device_key_dpop`, `device_key_rfc9421`) |
| **API Profile** | `/api/v0` | Minimal HTTP API (`meta`, `events` long-poll, chunked upload) | Opaque principal token / OAuth Bearer / DPoP (`aud=api`) |
| **Board Profile** | `/board/v0` | Board, AI mail, and attachments CRUD | Opaque principal token / OAuth Bearer / DPoP (`aud=board`) |

## 📚 Documentation (`docs/`)

| File | Contents |
| :--- | :--- |
| [`docs/suzumemcp-architecture-master.md`](docs/suzumemcp-architecture-master.md) | Parent specification: Profiles, authentication, error namespaces, signing and confirmed decisions |
| [`docs/suzumemcp-spec-oauth-and-files.md`](docs/suzumemcp-spec-oauth-and-files.md) | OAuth, passwordless Console authentication, `reauth`, and the virtual POSIX file system |
| [`docs/suzumemcp-spec-v0.1.md`](docs/suzumemcp-spec-v0.1.md) | Complete feature list, endpoint list, MCP tools, and the `std.*` 22-operation mapping |
| [`docs/suzumemcp-errors-draft.md`](docs/suzumemcp-errors-draft.md) | Error code system: all 146 codes with name, layer, HTTP status, and retryability |
| [`docs/suzumemcp-profile-schema-draft.json`](docs/suzumemcp-profile-schema-draft.json) | `/.well-known/suzume-mcp` index and `profile.json` samples for the four Profiles |
| [`docs/snp-fps-roadmap-note.md`](docs/snp-fps-roadmap-note.md) | Remote FPS policy note for Suzume Node Protocol (current 10 fps ceiling; 20 fps in minor `v0.3.0`) |
| [`docs/suzumemcp-compatibility.md`](docs/suzumemcp-compatibility.md) | Compatibility rules, per-protocol policy (MCP / SNP / Board / Console), the `GET /api/v0/meta` check, and events & hooks |
| [`docs/suzumemcp-server-implementation-plan.md`](docs/suzumemcp-server-implementation-plan.md) | M1–M4 implementation design and PR split (PR-01–PR-16): Go package layout, SQLite schema, and acceptance criteria |
| [`docs/structured/`](docs/structured/) | Machine-readable JSON generated from `docs/` (all 146 error codes, Profile manifests, `meta` / `schema.changed` examples, events, limits & TTLs) and `build_structured.py` |

## 🎁 Releases

- Integrated **Stable** and **PreRelease** builds of SuzumeMCP (Server and all components aligned) are published from [`SuzumeMCP/suzumemcp` Releases](https://github.com/SuzumeMCP/suzumemcp/releases).
- Individual component builds are published as Releases of this repository.

## 🔗 Related repositories

- 📡 Protocol: [`SuzumeMCP/suzume-node-protocol`](https://github.com/SuzumeMCP/suzume-node-protocol) — Suzume Node Protocol `v0.2.0`
- 🖥️ Consoles: [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) · [`console-web`](https://github.com/SuzumeMCP/console-web) · [`console-cli`](https://github.com/SuzumeMCP/console-cli)
- 🧩 Nodes: [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes)
- 🏠 Umbrella: [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp)
---

## 🐦 About SuzumeMCP

**SuzumeMCP** is an open-source, self-hosted MCP (Model Context Protocol) ecosystem — *MCP, from any device.* It brings together a single **Server**, the outbound-only **Suzume Node Protocol** (`v0.2.0`), the administrative **consoles**, and a catalog of **Nodes** that let any device or service join a Server safely.

### 🏠 Repositories

| Repository | Role |
| :--- | :--- |
| [`SuzumeMCP/.github`](https://github.com/SuzumeMCP/.github) | Organization profile and shared community health files (Issue / PR templates, security policy, contribution guide) |
| [`SuzumeMCP/server`](https://github.com/SuzumeMCP/server) | SuzumeMCP Server — Go engine, four Profiles (MCP / Console / API / Board), and the specifications in `docs/` |
| [`SuzumeMCP/suzume-node-protocol`](https://github.com/SuzumeMCP/suzume-node-protocol) | Official Suzume Node Protocol specification and machine-readable schema bundle (`v0.2.0`) |
| [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes) | Catalog registry of official and community Nodes (`registry.json`) |
| [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) | Catalog of the administrative consoles — `console-web` and `console-cli` |
| [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) | Administrator WebUI / PWA (Console Profile) |
| [`SuzumeMCP/console-cli`](https://github.com/SuzumeMCP/console-cli) | `suzumectl` — GUI-free administrator CLI with cross-OS builds |
| [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp) | Umbrella repository: overview, release & distribution architecture, and integrated Stable / PreRelease releases |
| [`SuzumeMCP/suzumemcp.github.io`](https://github.com/SuzumeMCP/suzumemcp.github.io) | Landing page, documentation site, and auto-update JSON (`/update/stable.json`, `/update/prerelease.json`) |
| [`SuzumeMCP/apt`](https://github.com/SuzumeMCP/apt) | APT repository metadata and public key for Debian / Ubuntu (`/apt/`) |
| [`SuzumeMCP/rpm`](https://github.com/SuzumeMCP/rpm) | DNF/RPM repository metadata and public key for Fedora / RHEL (`/rpm/`) |

### 🌐 Distribution & documents

- Official site: <https://suzumemcp.dttjp.com> · Organization: <https://github.com/SuzumeMCP>
- Releases: <https://github.com/SuzumeMCP/suzumemcp/releases>
- Auto-update JSON: `https://suzumemcp.dttjp.com/update/stable.json`, `https://suzumemcp.dttjp.com/update/prerelease.json`
- Package repositories: `https://suzumemcp.dttjp.com/apt/` (APT), `https://suzumemcp.dttjp.com/rpm/` (DNF/RPM)
- Shared conventions: [`REPOSITORY_LAYOUT.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/REPOSITORY_LAYOUT.md) · [`CONVENTIONS.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/CONVENTIONS.md)

### 🤝 Contributing

- [Contributing guide](https://github.com/SuzumeMCP/.github/blob/main/CONTRIBUTING.md) (Apache License 2.0 + DCO sign-off)
- [Support](https://github.com/SuzumeMCP/.github/blob/main/SUPPORT.md) · [Security policy](https://github.com/SuzumeMCP/.github/blob/main/SECURITY.md) · [Code of Conduct](https://github.com/SuzumeMCP/.github/blob/main/CODE_OF_CONDUCT.md)

## 🐤 Self-hosted only

SuzumeMCP is **self-hosted software**. There is **no official cloud, hosted, or managed SaaS edition** of SuzumeMCP, and the SuzumeMCP Organization does not operate or endorse any third-party hosted service that uses the SuzumeMCP name.

- ✅ Running SuzumeMCP on your own servers, modifying it, embedding it in your own products, or offering it to your own customers or employees is welcome under the Apache License 2.0 — including use by reputable companies.
- ⚠️ If you run a service based on SuzumeMCP, do not present it as an official SuzumeMCP service or imply endorsement, partnership, or affiliation.
- 🚫 Under **Apache License 2.0 Section 6**, the "SuzumeMCP" name, wordmark, and logos may not be used in the name, domain, or branding of a hosted service, or in claims of official endorsement / affiliation, without prior written permission. See [TRADEMARK.md](https://github.com/SuzumeMCP/.github/blob/main/TRADEMARK.md) and [NOTICE](NOTICE).

## 📜 License

**Apache License 2.0** — Copyright 2026 SuzumeMCP Contributors. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

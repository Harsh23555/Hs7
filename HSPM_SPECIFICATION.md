# HSPM Specification (HS7 Package Manager)

## Status
- **Implemented today inside `hs7`:** `hs7 new <dir>`, `hs7 lock <file.hs7>`, `hs7 pkg init`, `hs7 pkg verify`, `hs7 pkg audit` (local `hs7.toml` + SHA-256 `hs7.lock` + `S302` capability allowlists).
- **Not yet implemented:** standalone `hspm.exe` binary, remote registry HTTP client, SemVer solver, Ed25519 signature verification, vulnerability advisory database, `search`/`add`/`remove`/`update`/`publish`.

## Target Command Surface
| Command | Purpose | Current Status |
| --- | --- | --- |
| `hspm init` | Create hardened `hs7.toml` (`allow_unsafe = false`, `allow_gc = false`) | Partial (`hs7 pkg init` / `hs7 new`) |
| `hspm search <query>` | Query package registry | Planned (L8/L9) |
| `hspm add <pkg[@ver]>` | Add dependency + capability allowlist to `hs7.toml` | Planned (L8) |
| `hspm remove <pkg>` | Remove dependency and prune lockfile | Planned (L8) |
| `hspm install` | Fetch, verify SHA-256 + Ed25519 signature, cache packages | Planned (L8) |
| `hspm update` | Resolve compatible SemVer updates | Planned (L8) |
| `hspm audit` | Check `hs7.lock`, capability grants, and advisories | Partial (`hs7 pkg audit` / `verify`) |
| `hspm test` | Execute `@test` suite | Partial (`hs7 test`) |
| `hspm publish` | Sign and upload package tarball to registry | Planned (L9) |
| `hspm info <pkg>` | Print package metadata and capability requirements | Planned (L8) |

## Security Requirements
- **Zero silent install scripts:** Packages cannot run arbitrary build/install scripts with ambient OS authority.
- **Explicit capability allowlists:** Every dependency declares permitted capabilities in `hs7.toml`; exceeding grants fails compilation with `S302`.
- **Tamper detection:** Every locked module/package carries a FIPS 180-4 SHA-256 digest in `hs7.lock` (verified on every build/check/audit).
- **Reproducible builds:** Exact version pinning + normalized source checksums + deterministic build flags.

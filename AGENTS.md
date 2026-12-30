# AGENTS.md

`fmind/homebrew-tap` distributes `fmind` CLI releases as Homebrew casks for macOS and Linux (`arm64` and `amd64`).

It owns only the authorized tool catalog, generated casks, and verified updater, leaving tool source in upstream repos and Windows packages in `fmind/scoop-bucket`.

## Principles

- **Never hand-edit casks**: [update.yml](.github/workflows/update.yml) generates `Casks/*.rb` from [catalog.json](catalog.json) with byte-exact declarative syntax (`zap :not_required`, Homebrew >= 7.0.11) and no Ruby evaluation during validation.
- **Authorize tools via catalog**: [catalog.json](catalog.json) is the sole human-authorized tool registry (`https` homepage and descriptions free of Ruby metacharacters), synced with [update.yml](.github/workflows/update.yml) and [README.md](README.md).
- **Enforce cask-only layout**: Allow only regular non-symlink `Casks/<tool>.rb` files matching `catalog.json`, forbidding `Formula/`, `HomebrewFormula/`, case-variant cask folders, and root `*.rb` files.
- **Verify archives fail-closed**: `cmd/tap verify` fetches all four platform tarballs over pinned public-IP HTTPS from GitHub hosts, verifying SLSA provenance v1 from upstream `cd.yml` with self-hosted runners denied.
- **Inspect tar and binaries**: Every verified archive must pass tar traversal, collision, size, and single-stream checks, include `bash`, `zsh`, and `fish` completions, and match target 64-bit Mach-O or ELF headers.
- **Keep cask history monotonic**: `cmd/tap commit` writes via the GitHub Contents API inside the `tap-publish` environment, rejecting non-stable tags, downgrades, duplicate hashes, and same-version hash changes.
- **Split update privileges**: Keep archive fetching and attestation verification in read-only `verify` (`contents: read`), isolating `contents: write` strictly to `commit` on `refs/heads/main`.
- **Stay stdlib-only and locked**: Keep `go.mod` zero-dependency (`CGO_ENABLED=0`, `os.Root` containment, `govulncheck` isolated in `tools/`), pin Actions by SHA, regenerate `mise.lock` via `mise`, and commit zero secrets.
- **One owner for docs**: Keep install and attestation docs in [README.md](README.md), upstream issue routing in [CONTRIBUTING.md](CONTRIBUTING.md), and org security and conduct policies in `fmind/.github`.

## Commands

- **Full CI gate**: `mise run all` (runs `check` and `test`, then `build`). List tasks via `mise tasks`.
- **Offline checks & tests**: `mise run check`, `mise run test`, `go run ./cmd/tap validate`, or `go test -race ./internal/tap`.
- **Format & setup**: `mise run format` (Go and dprint) and `mise run install` (Go modules and Lefthook hooks).
- **Online audits & upgrades**: `mise run secure` (weekly in [security.yml](.github/workflows/security.yml)), `mise run vuln`, and `mise run upgrade`.

## Layout

- **`catalog.json` & `Casks/`**: Human-authorized tool metadata and auto-generated Homebrew casks (excluded from `dprint`, `typos`, and Go module scans).
- **`cmd/tap/` & `internal/tap/`**: Stdlib-only Go CLI (`validate`, `verify`, `commit`) and offline test suite.
- **`.github/workflows/` & `tools/`**: Offline CI ([ci.yml](.github/workflows/ci.yml)), weekly audit ([security.yml](.github/workflows/security.yml)), cask updater ([update.yml](.github/workflows/update.yml)), and `govulncheck` module.
- **`README.md` & `CONTRIBUTING.md`**: User install and SLSA verification docs, plus contribution rules routing tool issues upstream and security reports to `fmind/.github`.

## Gotchas

- **Sorted workflow options**: `cmd/tap validate` requires `inputs.tool.options` in [update.yml](.github/workflows/update.yml) to match `catalog.json` keys in exact alphabetical order.
- **Main-branch ref guard**: `cmd/tap verify` and `cmd/tap commit` refuse to run unless `GITHUB_REF` equals `refs/heads/main`.
- **CI requires Ruby syntax check**: `cmd/tap validate` skips `ruby -c` locally if `ruby` is absent, but fails when `CI=true` and `ruby` is missing.

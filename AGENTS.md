# AGENTS.md

`fmind/homebrew-tap` distributes `fmind` CLI releases as Homebrew casks for macOS and Linux (`arm64` and `amd64`).

It owns only the authorized tool catalog, generated casks, and verified updater, leaving tool source upstream and Windows packages in `fmind/scoop-bucket`.

## Principles

- **Catalog is the single authority**: Only tools listed in [catalog.json](catalog.json) are allowed, kept in sync with [update.yml](.github/workflows/update.yml), [README.md](README.md), and `Casks/`.
- **Generate, never hand-edit casks**: [update.yml](.github/workflows/update.yml) writes declarative `Casks/<tool>.rb` files with no Ruby evaluation during validation and no formulas or root Ruby files.
- **Verify before publishing**: Isolate read-only archive verification (pinned public-IP HTTPS, SLSA provenance, tar safety, binary headers) from `main`-only Contents API commits under `tap-publish`.
- **Keep history monotonic and live**: Reject prereleases, downgrades, hash replacements, and commits whose tool spec drifted from `main`'s [catalog.json](catalog.json).
- **Stay zero-dependency and locked**: Keep `go.mod` stdlib-only (`govulncheck` isolated in `tools/`), lock tools in `mise.lock`, and pin GitHub Actions by SHA.

## Commands

- **Full CI gate**: `mise run all` (runs `check` and `test` in parallel, then `build`).
- **Offline checks & formatting**: `mise run check`, `mise run test`, `mise run format`, `mise run install`, or `go run ./cmd/tap validate`.
- **Online audits & upgrades**: `mise run secure` (weekly in [security.yml](.github/workflows/security.yml)), `mise run vuln`, and `mise run upgrade`.

## Layout

- **`catalog.json` & `Casks/`**: Human-authorized tool metadata and auto-generated Homebrew casks (excluded from `dprint`, `typos`, and Go module scans).
- **`cmd/tap/` & `internal/tap/`**: Stdlib-only Go CLI (`validate`, `verify`, `commit`) and offline test suite.
- **`.github/workflows/` & `tools/`**: Offline CI ([ci.yml](.github/workflows/ci.yml)), weekly audit ([security.yml](.github/workflows/security.yml)), cask updater ([update.yml](.github/workflows/update.yml)), and `govulncheck` module.
- **`README.md` & `CONTRIBUTING.md`**: User install and attestation guide, plus contribution rules routing tool issues upstream and security reports to `fmind/.github`.

## Gotchas

- **Adding a tool takes three edits**: Add the entry in [catalog.json](catalog.json), keep `inputs.tool.options` alphabetical in [update.yml](.github/workflows/update.yml), and add the row to `Available tools` in [README.md](README.md).
- **Main-branch ref guard**: `cmd/tap verify` and `cmd/tap commit` refuse to run unless `GITHUB_REF` equals `refs/heads/main`.
- **CI requires Ruby syntax check**: `cmd/tap validate` skips `ruby -c` locally when `ruby` is absent, but fails when `CI=true` and `ruby` is missing.

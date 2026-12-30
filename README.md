# fmind/homebrew-tap

[![CI](https://github.com/fmind/homebrew-tap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/homebrew-tap/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-174EA6)](LICENSE)

[Homebrew](https://brew.sh/) tap for [fmind](https://www.fmind.dev/) command-line tools on macOS and Linux (`arm64` and `amd64`).

Windows users can install `data-gouv-fr`, `fmind`, and `supagents` through the [fmind Scoop bucket](https://github.com/fmind/scoop-bucket) (`bf` supports macOS and Linux only).

## Available tools

| Cask           | Repository                                                          | Description                                                                   |
| :------------- | :------------------------------------------------------------------ | :---------------------------------------------------------------------------- |
| `bf`           | [fmind/brain-framework](https://github.com/fmind/brain-framework)   | Turn a regular Git folder into a living second brain that you own forever     |
| `data-gouv-fr` | [fmind/data-gouv-fr-uai](https://github.com/fmind/data-gouv-fr-uai) | Search, query, and download French open datasets from data.gouv.fr            |
| `fmind`        | [fmind/cli](https://github.com/fmind/cli)                           | Read Médéric Hurier's portfolio and daily tech news, or bridge its MCP server |
| `supagents`    | [fmind/supagents](https://github.com/fmind/supagents)               | Compile shared Markdown subagent roles across AI coding tools                 |

## Install

Requires Homebrew 7.0.11 or later (`zap :not_required` cask syntax). Check your version with `brew --version`, and run `brew update` first if you disable auto-updates.

```bash
brew install fmind/tap/bf
brew install fmind/tap/data-gouv-fr
brew install fmind/tap/fmind
brew install fmind/tap/supagents
```

Each cask installs the binary together with `bash`, `zsh`, and `fish` completions.

Confirm the install with `bf --version`, `data-gouv-fr --version`, `fmind --version`, or `supagents --version`.

> **macOS note**: Binaries are standalone Go executables and not Apple-notarized.
>
> Verify build provenance in [Security](#security) before allowing a first run (or after an upgrade if Gatekeeper re-prompts).
>
> Then allow the binary in _System Settings > Privacy & Security_, or clear quarantine with `xattr -d com.apple.quarantine "$(brew --prefix)/bin/<tool>"`.

## Upgrade

Refresh Homebrew metadata first if auto-updates are disabled, then upgrade the installed cask:

```bash
brew update
brew upgrade fmind/tap/<tool>
```

## Uninstall

```bash
brew uninstall fmind/tap/<tool>
brew untap fmind/tap # optional: remove the tap
```

## Maintenance

Cask definitions under `Casks/` are updated automatically from [catalog.json](catalog.json) by a verified GitHub Actions workflow on each stable release.

Issues are disabled on this repository. Open tool issues and feature pull requests in the upstream repository listed in [Available tools](#available-tools) rather than editing `Casks/` here.

## Security

Every release archive ships with a GitHub SLSA build provenance attestation.

Fetch the archive before installing (`brew fetch --cask fmind/tap/<tool>`), check the cask version with `brew info --cask fmind/tap/<tool>`, and verify the cached archive with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify "$(brew --cache --cask fmind/tap/bf)" \
  --repo fmind/brain-framework --deny-self-hosted-runners \
  --signer-workflow fmind/brain-framework/.github/workflows/cd.yml --source-ref refs/tags/v<version>

gh attestation verify "$(brew --cache --cask fmind/tap/data-gouv-fr)" \
  --repo fmind/data-gouv-fr-uai --deny-self-hosted-runners \
  --signer-workflow fmind/data-gouv-fr-uai/.github/workflows/cd.yml --source-ref refs/tags/v<version>

gh attestation verify "$(brew --cache --cask fmind/tap/fmind)" \
  --repo fmind/cli --deny-self-hosted-runners \
  --signer-workflow fmind/cli/.github/workflows/cd.yml --source-ref refs/tags/v<version>

gh attestation verify "$(brew --cache --cask fmind/tap/supagents)" \
  --repo fmind/supagents --deny-self-hosted-runners \
  --signer-workflow fmind/supagents/.github/workflows/cd.yml --source-ref refs/tags/v<version>
```

Install the verified version without pulling newer tap metadata using `HOMEBREW_NO_AUTO_UPDATE=1 brew install fmind/tap/<tool>`.

Before clearing macOS quarantine on an already installed binary, confirm it matches the verified archive:

```bash
shasum -a 256 "$(brew --prefix)/bin/<tool>"
tar -xOf "$(brew --cache --cask fmind/tap/<tool>)" <tool> | shasum -a 256
```

Because Homebrew evaluates `Casks/*.rb` Ruby files on fetch and install, you can also download `<tool>_<version>_<os>_<arch>.tar.gz` directly from the upstream GitHub Release and verify it with `gh attestation verify`.

Report vulnerabilities via the [security policy](https://github.com/fmind/homebrew-tap/security/policy).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)

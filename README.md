# fmind/homebrew-tap

Homebrew tap for [fmind](https://www.fmind.dev/) command-line tools on macOS and Linux (`arm64` and `amd64`).

Windows users can install `fmind` and `supagents` through the [fmind Scoop bucket](https://github.com/fmind/scoop-bucket) (`bf` supports macOS and Linux only).

## Available tools

| Cask        | Repository                                                        | Description                                                                                     |
| :---------- | :---------------------------------------------------------------- | :---------------------------------------------------------------------------------------------- |
| `bf`        | [fmind/brain-framework](https://github.com/fmind/brain-framework) | Turn a regular Git folder into a living second brain that you own forever                       |
| `fmind`     | [fmind/cli](https://github.com/fmind/cli)                         | Read Médéric Hurier's portfolio and daily tech news from the terminal, or bridge its MCP server |
| `supagents` | [fmind/supagents](https://github.com/fmind/supagents)             | Compile shared Markdown subagent roles across AI coding tools                                   |

## Install

Requires Homebrew 7.0.11 or later. Run `brew update` first if you disable auto-updates.

```bash
brew install fmind/tap/bf
brew install fmind/tap/fmind
brew install fmind/tap/supagents
```

> **macOS note**: Binaries are static and not Apple-notarized.
>
> If Gatekeeper blocks a first run, verify build provenance in [Security](#security) first.
>
> Then allow the binary in _System Settings > Privacy & Security_, or clear quarantine with `xattr -d com.apple.quarantine "$(brew --prefix)/bin/<tool>"`.

## Upgrade and uninstall

```bash
brew upgrade fmind/tap/<tool>
brew uninstall fmind/tap/<tool>
```

## Maintenance

Cask definitions under `Casks/` are generated automatically by GoReleaser on each tagged release.

Open issues or pull requests in the upstream tool repository rather than editing `Casks/` directly.

## Security

Every release archive ships with a GitHub SLSA build provenance attestation.

Verify a cached cask archive with the [GitHub CLI](https://cli.github.com/), replacing `<tool>` (`bf`, `fmind`, `supagents`), `<repo>` (`brain-framework`, `cli`, `supagents`), and `<version>`:

```bash
gh attestation verify "$(brew --cache --cask fmind/tap/<tool>)" \
  --repo fmind/<repo> --deny-self-hosted-runners \
  --signer-workflow fmind/<repo>/.github/workflows/cd.yml --source-ref refs/tags/v<version>
```

Report vulnerabilities via the [security policy](https://github.com/fmind/homebrew-tap/security/policy).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)

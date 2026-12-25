# fmind/homebrew-tap

Homebrew tap for [fmind](https://www.fmind.dev/) command-line tools on macOS and Linux.

Cask definitions under `Casks/` are generated and updated automatically by GoReleaser on each tagged release.

## Install

```bash
brew install fmind/tap/bf
brew install fmind/tap/fmind
brew install fmind/tap/supagents
```

## Upgrade

```bash
brew upgrade fmind/tap/<tool>
```

## Available tools

| Cask        | Repository                                                        | Description                                                                                     |
| :---------- | :---------------------------------------------------------------- | :---------------------------------------------------------------------------------------------- |
| `bf`        | [fmind/brain-framework](https://github.com/fmind/brain-framework) | Turn a regular Git folder into a living second brain that you own forever                       |
| `fmind`     | [fmind/cli](https://github.com/fmind/cli)                         | Read Médéric Hurier's portfolio and daily tech news from the terminal, or bridge its MCP server |
| `supagents` | [fmind/supagents](https://github.com/fmind/supagents)             | Compile shared Markdown subagent roles across AI coding tools                                   |

> **macOS note**: Binaries are built statically without Apple notarization. If Gatekeeper blocks a first run, allow the binary in _System Settings > Privacy & Security_ or clear quarantine with `xattr -dr com.apple.quarantine "$(brew --prefix)/Caskroom/<tool>"`.

## Security

Report vulnerabilities via the [security policy](https://github.com/fmind/homebrew-tap/security/policy).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)

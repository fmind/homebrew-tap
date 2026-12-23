# fmind/homebrew-tap

Homebrew tap for [fmind](https://www.fmind.dev/) command-line tools on macOS and Linux.

Cask definitions under `Casks/` are generated and updated automatically by GoReleaser on each tagged release.

## Install

```bash
brew install fmind/tap/fmind
brew install fmind/tap/supagents
```

## Upgrade

```bash
brew upgrade fmind supagents
```

## Available tools

| Cask | Repository | Description |
| :--- | :--- | :--- |
| `fmind` | [fmind/cli](https://github.com/fmind/cli) | Read Médéric Hurier's portfolio and daily tech news from the terminal, or bridge its MCP server |
| `supagents` | [fmind/supagents](https://github.com/fmind/supagents) | Compile shared Markdown subagent roles across AI coding tools |

> **macOS note**: Binaries are built statically without Apple notarization. If Gatekeeper prompts on first run, install with `brew install --no-quarantine fmind/tap/<tool>`.

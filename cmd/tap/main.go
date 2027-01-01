// Command tap validates and updates Homebrew casks from catalog.json.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/fmind/homebrew-tap/internal/tap"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "validate":
		return runValidate(ctx, args[1:], stdout, stderr)
	case "verify":
		return runVerify(ctx, args[1:], stdout, stderr)
	case "commit":
		return runCommit(ctx, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runValidate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "Repository root directory.")
	if code, done := parseFlags(fs, args, "usage: tap validate [flags]", stdout, stderr); done {
		return code
	}
	if err := tap.ValidateRepo(ctx, *root); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "Repository root directory.")
	tool := fs.String("tool", "", "Tool name from catalog.json.")
	tag := fs.String("tag", "", "Expected release tag (defaults to latest published stable release).")
	ghOutput := fs.String("github-output", os.Getenv("GITHUB_OUTPUT"), "Path to GITHUB_OUTPUT file.")
	if code, done := parseFlags(fs, args, "usage: tap verify [flags]", stdout, stderr); done {
		return code
	}
	if *tool == "" {
		_, _ = fmt.Fprintln(stderr, "error: --tool is required")
		return 2
	}
	res, err := tap.Verify(ctx, tap.VerifyOptions{
		Root:         *root,
		Tool:         *tool,
		Tag:          *tag,
		Ref:          os.Getenv("GITHUB_REF"),
		GitHubOutput: *ghOutput,
		Stdout:       stdout,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *ghOutput == "" && !res.Skip {
		_, _ = fmt.Fprintf(stdout, "%s %s\n", *tool, res.Tag)
	}
	return 0
}

func runCommit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("commit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "Repository root directory.")
	repo := fs.String("repo", os.Getenv("GITHUB_REPOSITORY"), "Target GitHub repository (owner/repo).")
	tool := fs.String("tool", "", "Tool name from catalog.json.")
	tag := fs.String("tag", "", "Verified release tag (vX.Y.Z).")
	version := fs.String("version", "", "Verified semantic version (X.Y.Z).")
	hashDarwinArm64 := fs.String("hash-darwin-arm64", "", "Verified SHA-256 digest of darwin_arm64.tar.gz.")
	hashDarwinAmd64 := fs.String("hash-darwin-amd64", "", "Verified SHA-256 digest of darwin_amd64.tar.gz.")
	hashLinuxArm64 := fs.String("hash-linux-arm64", "", "Verified SHA-256 digest of linux_arm64.tar.gz.")
	hashLinuxAmd64 := fs.String("hash-linux-amd64", "", "Verified SHA-256 digest of linux_amd64.tar.gz.")
	if code, done := parseFlags(fs, args, "usage: tap commit [flags]", stdout, stderr); done {
		return code
	}
	if *repo == "" || *tool == "" || *tag == "" || *version == "" ||
		*hashDarwinArm64 == "" || *hashDarwinAmd64 == "" || *hashLinuxArm64 == "" || *hashLinuxAmd64 == "" {
		_, _ = fmt.Fprintln(stderr, "error: --repo, --tool, --tag, --version, and all four --hash-* flags are required")
		return 2
	}
	if _, err := tap.Commit(ctx, tap.CommitOptions{
		Root:    *root,
		Repo:    *repo,
		Tool:    *tool,
		Tag:     *tag,
		Version: *version,
		Hashes: tap.TargetHashes{
			DarwinArm64: *hashDarwinArm64,
			DarwinAmd64: *hashDarwinAmd64,
			LinuxArm64:  *hashLinuxArm64,
			LinuxAmd64:  *hashLinuxAmd64,
		},
		Ref:    os.Getenv("GITHUB_REF"),
		Stdout: stdout,
	}); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func parseFlags(fs *flag.FlagSet, args []string, usage string, stdout, stderr io.Writer) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(stdout, usage)
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return 0, true
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n\n%s\n", err, usage)
		fs.SetOutput(stderr)
		fs.PrintDefaults()
		return 2, true
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected arguments: %v\n", fs.Args())
		return 2, true
	}
	return 0, false
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: tap <command> [flags]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "commands:")
	_, _ = fmt.Fprintln(w, "  validate  Validate catalog.json, Casks/ definitions, update.yml options, and README.md")
	_, _ = fmt.Fprintln(w, "  verify    Verify latest published release tarballs, SLSA attestations, and binary arches")
	_, _ = fmt.Fprintln(w, "  commit    Build, validate, and commit a verified cask via GitHub Contents API")
}

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIUsageAndValidate(t *testing.T) {
	t.Parallel()

	t.Run("no args exits 2", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), nil, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("help exits 0", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"--help"}, &out, &errBuf); code != 0 {
			t.Fatalf("code = %d, want 0", code)
		}
	})

	t.Run("unknown command exits 2", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"bogus"}, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("validate live repo exits 0", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"validate", "--root", filepath.Join("..", "..")}, &out, &errBuf); code != 0 {
			t.Fatalf("code = %d, stderr = %q", code, errBuf.String())
		}
	})

	t.Run("validate missing root exits 1", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"validate", "--root", filepath.Join(t.TempDir(), "missing")}, &out, &errBuf); code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
	})

	t.Run("verify and commit flag validation", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		if code := run(t.Context(), []string{"verify"}, &out, &errBuf); code != 2 {
			t.Fatalf("verify code = %d, want 2", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"commit", "--tool", "bf"}, &out, &errBuf); code != 2 {
			t.Fatalf("commit code = %d, want 2", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"validate", "--help"}, &out, &errBuf); code != 0 {
			t.Fatalf("validate --help code = %d, want 0", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"validate", "--bogus"}, &out, &errBuf); code != 2 {
			t.Fatalf("validate --bogus code = %d, want 2", code)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"validate", "extra"}, &out, &errBuf); code != 2 {
			t.Fatalf("validate extra code = %d, want 2", code)
		}
	})
}

func TestCLINonMainRefusal(t *testing.T) {
	t.Setenv("GITHUB_REF", "refs/heads/feature")
	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{"verify", "--root", filepath.Join("..", ".."), "--tool", "bf"}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "refs/heads/main") {
		t.Fatalf("verify code = %d, stderr = %q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run(t.Context(), []string{
		"commit",
		"--root", filepath.Join("..", ".."),
		"--repo", "fmind/homebrew-tap",
		"--tool", "bf",
		"--tag", "v44.0.0",
		"--version", "44.0.0",
		"--hash-darwin-arm64", "1111111111111111111111111111111111111111111111111111111111111111",
		"--hash-darwin-amd64", "2222222222222222222222222222222222222222222222222222222222222222",
		"--hash-linux-arm64", "3333333333333333333333333333333333333333333333333333333333333333",
		"--hash-linux-amd64", "4444444444444444444444444444444444444444444444444444444444444444",
	}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "refs/heads/main") {
		t.Fatalf("commit code = %d, stderr = %q", code, errBuf.String())
	}
}

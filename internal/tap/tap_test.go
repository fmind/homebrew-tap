package tap_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fmind/homebrew-tap/internal/tap"
)

const (
	h1 = "1111111111111111111111111111111111111111111111111111111111111111"
	h2 = "2222222222222222222222222222222222222222222222222222222222222222"
	h3 = "3333333333333333333333333333333333333333333333333333333333333333"
	h4 = "4444444444444444444444444444444444444444444444444444444444444444"
	h5 = "5555555555555555555555555555555555555555555555555555555555555555"
)

var (
	validHashes = tap.TargetHashes{DarwinArm64: h1, DarwinAmd64: h2, LinuxArm64: h3, LinuxAmd64: h4}
	altHashes   = tap.TargetHashes{DarwinArm64: h2, DarwinAmd64: h3, LinuxArm64: h4, LinuxAmd64: h5}
)

type fakeCall struct {
	stdin []byte
	args  []string
}

type fakeRunner struct {
	handler func(call fakeCall) (stdout, stderr []byte, err error)
	calls   []fakeCall
}

func (f *fakeRunner) RunGH(_ context.Context, stdin []byte, args ...string) (stdout, stderr []byte, err error) {
	call := fakeCall{
		stdin: slices.Clone(stdin),
		args:  slices.Clone(args),
	}
	f.calls = append(f.calls, call)
	return f.handler(call)
}

func noSleep(_ context.Context, _ time.Duration) error { return nil }

type tarEntrySpec struct {
	name     string
	typeflag byte
	linkname string
	body     []byte
}

func makeMinimalMachO(cpu macho.Cpu, pad byte) []byte {
	buf := make([]byte, 33)
	binary.LittleEndian.PutUint32(buf[0:4], macho.Magic64)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(cpu))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(macho.TypeExec))
	buf[32] = pad
	return buf
}

func makeMinimalELF(machine elf.Machine, pad byte) []byte {
	buf := make([]byte, 65)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	buf[64] = pad
	return buf
}

func makeTarGzBytes(t *testing.T, entries []tarEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, entry := range entries {
		tf := entry.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     entry.name,
			Mode:     0o755,
			Size:     int64(len(entry.body)),
			Typeflag: tf,
			Linkname: entry.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", entry.name, err)
		}
		if tf == tar.TypeReg && len(entry.body) > 0 {
			if _, err := tw.Write(entry.body); err != nil {
				t.Fatalf("write tar body %s: %v", entry.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func validAlphaEntries(bin []byte) []tarEntrySpec {
	return []tarEntrySpec{
		{name: "alpha", body: bin},
		{name: "completions/alpha.bash", body: []byte("# bash")},
		{name: "completions/alpha.zsh", body: []byte("# zsh")},
		{name: "completions/alpha.fish", body: []byte("# fish")},
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeAttestationJSON(subjects map[string]string) []byte {
	parts := make([]string, 0, len(subjects))
	for name, digest := range subjects {
		parts = append(parts, fmt.Sprintf(`{"name":%q,"digest":{"sha256":%q}}`, name, digest))
	}
	return fmt.Appendf(nil, `[{"verificationResult":{"statement":{"subject":[%s]}}}]`, strings.Join(parts, ","))
}

func wrapBase64(raw []byte) string {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	for i := 0; i < len(enc); i += 60 {
		end := min(i+60, len(enc))
		b.WriteString(enc[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}

func writeValidFixtureRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "catalog.json"), `{
  "alpha": {
    "repo": "fmind/alpha",
    "homepage": "https://example.com/alpha",
    "description": "Alpha CLI tool"
  },
  "beta": {
    "repo": "fmind/beta",
    "homepage": "https://example.com/beta",
    "description": "Beta CLI tool"
  }
}
`)
	alphaSpec := tap.ToolSpec{Repo: "fmind/alpha", Homepage: "https://example.com/alpha", Description: "Alpha CLI tool"}
	betaSpec := tap.ToolSpec{Repo: "fmind/beta", Homepage: "https://example.com/beta", Description: "Beta CLI tool"}
	alphaCask, err := tap.RenderCask("alpha", alphaSpec, "1.2.3", validHashes)
	if err != nil {
		t.Fatalf("render alpha: %v", err)
	}
	betaCask, err := tap.RenderCask("beta", betaSpec, "2.0.0", altHashes)
	if err != nil {
		t.Fatalf("render beta: %v", err)
	}
	mustWrite(t, filepath.Join(dir, "Casks", "alpha.rb"), string(alphaCask))
	mustWrite(t, filepath.Join(dir, "Casks", "beta.rb"), string(betaCask))
	mustWrite(t, filepath.Join(dir, ".github", "workflows", "update.yml"), `name: Update cask
on:
  workflow_dispatch:
    inputs:
      tool:
        required: true
        type: choice
        options:
          - alpha
          - beta
`)
	mustWrite(t, filepath.Join(dir, "README.md"), `# Fixture Tap

## Available tools

| Cask    | Repository                                        | Description    |
| :------ | :------------------------------------------------ | :------------- |
| `+"`alpha`"+` | [fmind/alpha](https://github.com/fmind/alpha)     | Alpha CLI tool |
| `+"`beta`"+`  | [fmind/beta](https://github.com/fmind/beta)       | Beta CLI tool  |
`)
	return dir
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func TestValidateLiveRepo(t *testing.T) {
	t.Parallel()
	if err := tap.ValidateRepo(t.Context(), filepath.Join("..", "..")); err != nil {
		t.Fatalf("ValidateRepo(live) failed: %v", err)
	}
}

func TestValidateRubyCheck(t *testing.T) {
	dir := writeValidFixtureRepo(t)

	t.Run("CI=true without ruby fails closed", func(t *testing.T) {
		t.Setenv("CI", "true")
		t.Setenv("PATH", t.TempDir())
		err := tap.ValidateRepo(t.Context(), dir)
		if err == nil || !strings.Contains(err.Error(), "ruby is required in CI") {
			t.Fatalf("ValidateRepo error = %v, want ruby required in CI", err)
		}
	})

	t.Run("stub ruby validates piped stdin without file path args", func(t *testing.T) {
		binDir := t.TempDir()
		stubPath := filepath.Join(binDir, "ruby")
		script := "#!/bin/sh\n" +
			"if [ \"$#\" -ne 1 ] || [ \"$1\" != \"-c\" ]; then\n" +
			"  echo \"unexpected args: $*\" >&2\n" +
			"  exit 2\n" +
			"fi\n" +
			"found=0\n" +
			"while IFS= read -r line; do\n" +
			"  case \"$line\" in\n" +
			"    *'cask \"'*) found=1 ;;\n" +
			"  esac\n" +
			"done\n" +
			"if [ \"$found\" -ne 1 ]; then\n" +
			"  echo \"missing cask stdin\" >&2\n" +
			"  exit 3\n" +
			"fi\n"
		if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CI", "true")
		t.Setenv("PATH", binDir)
		if err := tap.ValidateRepo(t.Context(), dir); err != nil {
			t.Fatalf("ValidateRepo with stub ruby failed: %v", err)
		}
	})

	t.Run("stub ruby syntax failure surfaces stderr", func(t *testing.T) {
		binDir := t.TempDir()
		stubPath := filepath.Join(binDir, "ruby")
		script := "#!/bin/sh\necho 'syntax error on stdin' >&2\nexit 1\n"
		if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CI", "true")
		t.Setenv("PATH", binDir)
		err := tap.ValidateRepo(t.Context(), dir)
		if err == nil || !strings.Contains(err.Error(), "ruby syntax check failed") || !strings.Contains(err.Error(), "syntax error on stdin") {
			t.Fatalf("ValidateRepo error = %v, want ruby syntax error", err)
		}
	})
}

func TestValidateRepoCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		mutate  func(t *testing.T, dir string)
		wantErr string
	}{
		{name: "valid fixture", mutate: func(*testing.T, string) {}},
		{
			name: "unexpected Formula directory rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "Formula", "evil.rb"), "class Evil; end\n")
			},
			wantErr: "unexpected Formula path",
		},
		{
			name: "HomebrewFormula directory rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "HomebrewFormula", "evil.rb"), "class Evil; end\n")
			},
			wantErr: "unexpected Formula path",
		},
		{
			name: "lowercase formula directory rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "formula", "evil.rb"), "class Evil; end\n")
			},
			wantErr: "unexpected Formula path",
		},
		{
			name: "lowercase casks directory rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.RemoveAll(filepath.Join(dir, "Casks")); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, filepath.Join(dir, "casks", "evil.rb"), "cask 'evil' do; end\n")
			},
			wantErr: "case-variant Casks path",
		},
		{
			name: "root ruby file rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "evil.rb"), "class Evil; end\n")
			},
			wantErr: "unexpected root Ruby file",
		},
		{
			name: "deleted cask rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.Remove(filepath.Join(dir, "Casks", "beta.rb")); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "do not match catalog",
		},
		{
			name: "hidden dotfile cask rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "Casks", ".evil.rb"), "system('id')\n")
			},
			wantErr: "do not match catalog",
		},
		{
			name: "symlink inside Casks rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "Casks", "beta.rb")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("alpha.rb", p); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "regular non-symlink file",
		},
		{
			name: "postflight Ruby hook rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "Casks", "alpha.rb")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), "zap :not_required", "postflight { system 'id' }\n  zap :not_required", 1)
				mustWrite(t, p, patched)
			},
			wantErr: "drifted from canonical",
		},
		{
			name: "duplicate platform hashes rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, "Casks", "alpha.rb")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				patched := strings.Replace(string(raw), h2, h1, 1)
				mustWrite(t, p, patched)
			},
			wantErr: "distinct",
		},
		{
			name: "ruby string interpolation in catalog description rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "catalog.json"), `{
  "alpha": {
    "repo": "fmind/alpha",
    "homepage": "https://example.com/alpha",
    "description": "Evil #{system('id')}"
  }
}
`)
			},
			wantErr: "Ruby string metacharacters",
		},
		{
			name: "workflow options drift rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, ".github", "workflows", "update.yml"), `name: Update cask
on:
  workflow_dispatch:
    inputs:
      tool:
        options:
          - alpha
`)
			},
			wantErr: "inputs.tool.options",
		},
		{
			name: "empty catalog rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "catalog.json"), `{}`)
			},
			wantErr: "at least one tool",
		},
		{
			name: "missing README table rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "README.md"), "# Fixture Tap\n")
			},
			wantErr: "missing Available tools table",
		},
		{
			name: "README description drift rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "README.md"), `# Fixture Tap

## Available tools

| Cask | Repository | Description |
| :--- | :--------- | :---------- |
| `+"`alpha`"+` | [fmind/alpha](https://github.com/fmind/alpha) | Stale description |
| `+"`beta`"+` | [fmind/beta](https://github.com/fmind/beta) | Beta CLI tool |
`)
			},
			wantErr: "Available tools table does not match catalog.json",
		},
		{
			name: "README unsorted rows rejected",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				mustWrite(t, filepath.Join(dir, "README.md"), `# Fixture Tap

## Available tools

| Cask | Repository | Description |
| :--- | :--------- | :---------- |
| `+"`beta`"+` | [fmind/beta](https://github.com/fmind/beta) | Beta CLI tool |
| `+"`alpha`"+` | [fmind/alpha](https://github.com/fmind/alpha) | Alpha CLI tool |
`)
			},
			wantErr: "Available tools table does not match catalog.json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeValidFixtureRepo(t)
			tc.mutate(t, dir)
			err := tap.ValidateRepo(t.Context(), dir)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateRepo unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateRepo error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseSemVerAndBlobSHA1(t *testing.T) {
	t.Parallel()

	v9, err := tap.ParseSemVer("9.0.0")
	if err != nil {
		t.Fatalf("ParseSemVer(9.0.0): %v", err)
	}
	v10, err := tap.ParseSemVer("10.0.0")
	if err != nil {
		t.Fatalf("ParseSemVer(10.0.0): %v", err)
	}
	if v10.Compare(v9) <= 0 {
		t.Fatalf("expected 10.0.0 > 9.0.0")
	}
	for _, bad := range []string{
		"", "1.2", "01.2.3", "1.2.3-rc.1", "v1.2.3",
		"1.-2.3", "+1.2.3", "+01.2.3", "1.-0.3", "-00.0.0",
	} {
		if _, err := tap.ParseSemVer(bad); err == nil {
			t.Errorf("ParseSemVer(%q) succeeded, want error", bad)
		}
	}
	if got, want := tap.GitBlobSHA1([]byte("hello\n")), "ce013625030ba8dba906f756967f9e9ca394464a"; got != want {
		t.Fatalf("GitBlobSHA1 = %q, want %q", got, want)
	}
	if _, _, err := tap.ParseStableTag("1.2.3"); err == nil {
		t.Error("ParseStableTag(1.2.3) succeeded, want error")
	}
	if tap.IsValidRepo("fmind/..") || tap.IsValidRepo("bad") || !tap.IsValidRepo("fmind/cli") {
		t.Error("IsValidRepo mismatch")
	}
}

func makeAllFourTarballs(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"darwin_arm64": makeTarGzBytes(t, validAlphaEntries(makeMinimalMachO(macho.CpuArm64, 1))),
		"darwin_amd64": makeTarGzBytes(t, validAlphaEntries(makeMinimalMachO(macho.CpuAmd64, 2))),
		"linux_arm64":  makeTarGzBytes(t, validAlphaEntries(makeMinimalELF(elf.EM_AARCH64, 3))),
		"linux_amd64":  makeTarGzBytes(t, validAlphaEntries(makeMinimalELF(elf.EM_X86_64, 4))),
	}
}

func TestVerifySuccessAndSkip(t *testing.T) {
	t.Parallel()

	dir := writeValidFixtureRepo(t)
	tarballs := makeAllFourTarballs(t)
	subjects := map[string]string{
		"alpha_10.0.0_darwin_arm64.tar.gz": sha256Hex(tarballs["darwin_arm64"]),
		"alpha_10.0.0_darwin_amd64.tar.gz": sha256Hex(tarballs["darwin_amd64"]),
		"alpha_10.0.0_linux_arm64.tar.gz":  sha256Hex(tarballs["linux_arm64"]),
		"alpha_10.0.0_linux_amd64.tar.gz":  sha256Hex(tarballs["linux_amd64"]),
	}
	attestJSON := makeAttestationJSON(subjects)

	attempts := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for target, data := range tarballs {
			if strings.HasSuffix(r.URL.Path, "_"+target+".tar.gz") {
				if target == "darwin_arm64" {
					attempts++
					if attempts == 1 {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				}
				_, _ = w.Write(data)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	releasesJSON := `[
		[
			{"tag_name": "v11.0.0", "draft": true, "prerelease": false},
			{"tag_name": "v+12.0.0", "draft": false, "prerelease": false},
			{"tag_name": "v10.1.0", "draft": false, "prerelease": true},
			{"tag_name": "v9.9.9", "draft": false, "prerelease": false}
		],
		[
			{"tag_name": "v10.0.0", "draft": false, "prerelease": false}
		]
	]`

	var apiCalls [][]string
	var attestCalls [][]string
	var attestedBasenames []string
	runner := &fakeRunner{
		handler: func(call fakeCall) ([]byte, []byte, error) {
			if len(call.args) >= 1 && call.args[0] == "api" {
				apiCalls = append(apiCalls, call.args)
				return []byte(releasesJSON), nil, nil
			}
			if len(call.args) >= 2 && call.args[0] == "attestation" && call.args[1] == "verify" {
				attestCalls = append(attestCalls, call.args)
				archivePath := call.args[len(call.args)-1]
				if _, statErr := os.Stat(archivePath); statErr != nil {
					t.Errorf("archive path %q missing: %v", archivePath, statErr)
				}
				attestedBasenames = append(attestedBasenames, filepath.Base(archivePath))
				return attestJSON, nil, nil
			}
			return nil, []byte("unexpected"), errors.New("unexpected")
		},
	}

	outFile := filepath.Join(t.TempDir(), "gh_out")
	res, err := tap.Verify(t.Context(), tap.VerifyOptions{
		Root:           dir,
		Tool:           "alpha",
		Tag:            "v10.0.0",
		Ref:            tap.RequiredRef,
		GitHubOutput:   outFile,
		ReleaseBaseURL: srv.URL,
		HTTPClient:     srv.Client(),
		Runner:         runner,
		Sleep:          noSleep,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if res.Skip || res.Tag != "v10.0.0" || res.Version != "10.0.0" {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}
	wantAPI := []string{"api", "--paginate", "--slurp", "--", "repos/fmind/alpha/releases?per_page=100"}
	if len(apiCalls) != 1 || !slices.Equal(apiCalls[0], wantAPI) {
		t.Fatalf("gh api args = %v, want %v", apiCalls, wantAPI)
	}
	wantArchives := []string{
		"alpha_10.0.0_darwin_arm64.tar.gz",
		"alpha_10.0.0_darwin_amd64.tar.gz",
		"alpha_10.0.0_linux_arm64.tar.gz",
		"alpha_10.0.0_linux_amd64.tar.gz",
	}
	if !slices.Equal(attestedBasenames, wantArchives) {
		t.Fatalf("attested archives = %v, want %v", attestedBasenames, wantArchives)
	}
	wantAttestPrefix := []string{
		"attestation", "verify",
		"--repo", "fmind/alpha",
		"--deny-self-hosted-runners",
		"--signer-workflow", "fmind/alpha/.github/workflows/cd.yml",
		"--source-ref", "refs/tags/v10.0.0",
		"--predicate-type", "https://slsa.dev/provenance/v1",
		"--format", "json",
		"--",
	}
	for _, args := range attestCalls {
		if len(args) != len(wantAttestPrefix)+1 || !slices.Equal(args[:len(wantAttestPrefix)], wantAttestPrefix) {
			t.Errorf("attestation args = %v, want prefix %v + archive path", args, wantAttestPrefix)
		}
	}
	outBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	wantHashes := tap.TargetHashes{
		DarwinArm64: sha256Hex(tarballs["darwin_arm64"]),
		DarwinAmd64: sha256Hex(tarballs["darwin_amd64"]),
		LinuxArm64:  sha256Hex(tarballs["linux_arm64"]),
		LinuxAmd64:  sha256Hex(tarballs["linux_amd64"]),
	}
	if res.Hashes != wantHashes {
		t.Fatalf("res.Hashes = %+v, want %+v", res.Hashes, wantHashes)
	}
	wantOut := fmt.Sprintf(
		"skip=false\ntag=v10.0.0\nversion=10.0.0\nhash_darwin_arm64=%s\nhash_darwin_amd64=%s\nhash_linux_arm64=%s\nhash_linux_amd64=%s\n",
		wantHashes.DarwinArm64, wantHashes.DarwinAmd64, wantHashes.LinuxArm64, wantHashes.LinuxAmd64,
	)
	if string(outBytes) != wantOut {
		t.Fatalf("GITHUB_OUTPUT mismatch:\ngot:\n%s\nwant:\n%s", string(outBytes), wantOut)
	}

	skipOut := filepath.Join(t.TempDir(), "skip_out")
	var stdout bytes.Buffer
	skipRes, err := tap.Verify(t.Context(), tap.VerifyOptions{
		Root:         dir,
		Tool:         "alpha",
		Tag:          "v9.9.9",
		Ref:          tap.RequiredRef,
		GitHubOutput: skipOut,
		Runner:       runner,
		Stdout:       &stdout,
	})
	if err != nil || !skipRes.Skip {
		t.Fatalf("expected skip=true, got %+v err=%v", skipRes, err)
	}
	skipBytes, err := os.ReadFile(skipOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(skipBytes) != "skip=true\n" {
		t.Fatalf("skip GITHUB_OUTPUT = %q, want %q", string(skipBytes), "skip=true\n")
	}

	if _, newerErr := tap.Verify(t.Context(), tap.VerifyOptions{
		Root:   dir,
		Tool:   "alpha",
		Tag:    "v10.0.1",
		Ref:    tap.RequiredRef,
		Runner: runner,
	}); newerErr == nil || !strings.Contains(newerErr.Error(), "newer than latest") {
		t.Fatalf("expected newer-tag refusal, got %v", newerErr)
	}
}

func TestVerifySecurityRefusals(t *testing.T) {
	t.Parallel()

	dir := writeValidFixtureRepo(t)
	releasesJSON := `[[{"tag_name":"v1.0.0","draft":false,"prerelease":false}]]`

	serveMap := func(t *testing.T, m map[string][]byte) *httptest.Server {
		t.Helper()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for target, data := range m {
				if strings.HasSuffix(r.URL.Path, "_"+target+".tar.gz") {
					_, _ = w.Write(data)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	runnerFor := func(m map[string][]byte) *fakeRunner {
		subjects := make(map[string]string, len(m))
		for target, data := range m {
			subjects["alpha_1.0.0_"+target+".tar.gz"] = sha256Hex(data)
		}
		attestJSON := makeAttestationJSON(subjects)
		return &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if call.args[0] == "api" {
					return []byte(releasesJSON), nil, nil
				}
				return attestJSON, nil, nil
			},
		}
	}

	t.Run("refuses non-main ref", func(t *testing.T) {
		t.Parallel()
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{Root: dir, Tool: "alpha", Ref: "refs/heads/feature"})
		if err == nil || !strings.Contains(err.Error(), "refs/heads/main") {
			t.Fatalf("expected non-main error, got %v", err)
		}
	})

	t.Run("refuses swapped darwin_arm64 and darwin_amd64 via subject binding", func(t *testing.T) {
		t.Parallel()
		orig := makeAllFourTarballs(t)
		swapped := map[string][]byte{
			"darwin_arm64": orig["darwin_amd64"],
			"darwin_amd64": orig["darwin_arm64"],
			"linux_arm64":  orig["linux_arm64"],
			"linux_amd64":  orig["linux_amd64"],
		}
		srv := serveMap(t, swapped)
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(orig), Sleep: noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "do not bind expected archive name") {
			t.Fatalf("expected subject-binding error, got %v", err)
		}
	})

	t.Run("refuses wrong Mach-O cpu or non-executable", func(t *testing.T) {
		t.Parallel()
		m := makeAllFourTarballs(t)
		m["darwin_arm64"] = makeTarGzBytes(t, validAlphaEntries(makeMinimalMachO(macho.CpuAmd64, 9)))
		srv := serveMap(t, m)
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "Mach-O header") {
			t.Fatalf("expected Mach-O header error, got %v", err)
		}

		dylib := makeMinimalMachO(macho.CpuArm64, 9)
		binary.LittleEndian.PutUint32(dylib[12:16], uint32(macho.TypeDylib))
		m2 := makeAllFourTarballs(t)
		m2["darwin_arm64"] = makeTarGzBytes(t, validAlphaEntries(dylib))
		srv2 := serveMap(t, m2)
		_, err2 := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv2.URL, HTTPClient: srv2.Client(), Runner: runnerFor(m2), Sleep: noSleep,
		})
		if err2 == nil || !strings.Contains(err2.Error(), "Mach-O header") {
			t.Fatalf("expected dylib Mach-O rejection, got %v", err2)
		}
	})

	t.Run("refuses wrong ELF machine or FreeBSD ABI", func(t *testing.T) {
		t.Parallel()
		m := makeAllFourTarballs(t)
		m["linux_amd64"] = makeTarGzBytes(t, validAlphaEntries(makeMinimalELF(elf.EM_AARCH64, 9)))
		srv := serveMap(t, m)
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "ELF header") {
			t.Fatalf("expected ELF header error, got %v", err)
		}

		freebsd := makeMinimalELF(elf.EM_X86_64, 9)
		freebsd[7] = byte(elf.ELFOSABI_FREEBSD)
		m2 := makeAllFourTarballs(t)
		m2["linux_amd64"] = makeTarGzBytes(t, validAlphaEntries(freebsd))
		srv2 := serveMap(t, m2)
		_, err2 := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv2.URL, HTTPClient: srv2.Client(), Runner: runnerFor(m2), Sleep: noSleep,
		})
		if err2 == nil || !strings.Contains(err2.Error(), "ELF header") {
			t.Fatalf("expected FreeBSD ELF rejection, got %v", err2)
		}
	})

	t.Run("refuses concatenated multi-member gzip stream", func(t *testing.T) {
		t.Parallel()
		m := makeAllFourTarballs(t)
		m["darwin_arm64"] = append(slices.Clone(m["darwin_arm64"]), m["darwin_arm64"]...)
		srv := serveMap(t, m)
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "trailing bytes or multi-stream") {
			t.Fatalf("expected multi-stream rejection, got %v", err)
		}
	})

	t.Run("refuses non-zero trailing decompressed bytes after tar EOF", func(t *testing.T) {
		t.Parallel()
		m := makeAllFourTarballs(t)
		var rawTar bytes.Buffer
		tw := tar.NewWriter(&rawTar)
		for _, entry := range validAlphaEntries(makeMinimalMachO(macho.CpuArm64, 1)) {
			hdr := &tar.Header{Name: entry.name, Mode: 0o755, Size: int64(len(entry.body)), Typeflag: tar.TypeReg}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(entry.body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		rawTar.WriteString("trailing-junk")
		var gz bytes.Buffer
		gzw := gzip.NewWriter(&gz)
		if _, err := gzw.Write(rawTar.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := gzw.Close(); err != nil {
			t.Fatal(err)
		}
		m["darwin_arm64"] = gz.Bytes()
		srv := serveMap(t, m)
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "non-zero trailing decompressed bytes") {
			t.Fatalf("expected non-zero trailing bytes rejection, got %v", err)
		}
	})

	t.Run("accepts Linux PIE ET_DYN with ELFOSABI_LINUX", func(t *testing.T) {
		t.Parallel()
		pieArm := makeMinimalELF(elf.EM_AARCH64, 11)
		pieArm[7] = byte(elf.ELFOSABI_LINUX)
		binary.LittleEndian.PutUint16(pieArm[16:18], uint16(elf.ET_DYN))

		pieAmd := makeMinimalELF(elf.EM_X86_64, 12)
		pieAmd[7] = byte(elf.ELFOSABI_LINUX)
		binary.LittleEndian.PutUint16(pieAmd[16:18], uint16(elf.ET_DYN))

		m := makeAllFourTarballs(t)
		m["linux_arm64"] = makeTarGzBytes(t, validAlphaEntries(pieArm))
		m["linux_amd64"] = makeTarGzBytes(t, validAlphaEntries(pieAmd))
		srv := serveMap(t, m)
		if _, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
		}); err != nil {
			t.Fatalf("expected ET_DYN/ELFOSABI_LINUX to be accepted, got %v", err)
		}
	})

	t.Run("refuses tar exceeding max entry limit", func(t *testing.T) {
		t.Parallel()
		entries := validAlphaEntries(makeMinimalMachO(macho.CpuArm64, 1))
		for i := range 253 {
			entries = append(entries, tarEntrySpec{name: fmt.Sprintf("extra/file-%03d.txt", i), body: []byte("x")})
		}
		m := makeAllFourTarballs(t)
		m["darwin_arm64"] = makeTarGzBytes(t, entries)
		srv := serveMap(t, m)
		_, err := tap.Verify(t.Context(), tap.VerifyOptions{
			Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
			ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
		})
		if err == nil || !strings.Contains(err.Error(), "entry limit") {
			t.Fatalf("expected entry limit error, got %v", err)
		}
	})

	tarCases := []struct {
		name    string
		entries []tarEntrySpec
		wantErr string
	}{
		{
			name:    "missing completions",
			entries: []tarEntrySpec{{name: "alpha", body: makeMinimalMachO(macho.CpuArm64, 1)}},
			wantErr: "missing",
		},
		{
			name: "symlink member",
			entries: append(validAlphaEntries(makeMinimalMachO(macho.CpuArm64, 1)),
				tarEntrySpec{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}),
			wantErr: "disallowed tar member type",
		},
		{
			name: "path traversal",
			entries: append(validAlphaEntries(makeMinimalMachO(macho.CpuArm64, 1)),
				tarEntrySpec{name: "../evil", body: []byte("bad")}),
			wantErr: "traversal",
		},
		{
			name: "case-colliding duplicate entries",
			entries: append(validAlphaEntries(makeMinimalMachO(macho.CpuArm64, 1)),
				tarEntrySpec{name: "ALPHA", body: []byte("dup")}),
			wantErr: "case-colliding",
		},
		{
			name: "regular file with trailing dot segment",
			entries: []tarEntrySpec{
				{name: "alpha/.", typeflag: tar.TypeReg, body: makeMinimalMachO(macho.CpuArm64, 1)},
				{name: "completions/alpha.bash", body: []byte("# bash")},
				{name: "completions/alpha.zsh", body: []byte("# zsh")},
				{name: "completions/alpha.fish", body: []byte("# fish")},
			},
			wantErr: "trailing slash on regular tar member",
		},
		{
			name: "empty required completion file",
			entries: []tarEntrySpec{
				{name: "alpha", body: makeMinimalMachO(macho.CpuArm64, 1)},
				{name: "completions/alpha.bash", body: nil},
				{name: "completions/alpha.zsh", body: []byte("# zsh")},
				{name: "completions/alpha.fish", body: []byte("# fish")},
			},
			wantErr: "empty required member",
		},
	}

	for _, tc := range tarCases {
		t.Run("refuses tar "+tc.name, func(t *testing.T) {
			t.Parallel()
			m := makeAllFourTarballs(t)
			m["darwin_arm64"] = makeTarGzBytes(t, tc.entries)
			srv := serveMap(t, m)
			_, err := tap.Verify(t.Context(), tap.VerifyOptions{
				Root: dir, Tool: "alpha", Ref: tap.RequiredRef,
				ReleaseBaseURL: srv.URL, HTTPClient: srv.Client(), Runner: runnerFor(m), Sleep: noSleep,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestCommitLifecycleAndGuards(t *testing.T) {
	t.Parallel()

	dir := writeValidFixtureRepo(t)
	catBytes, err := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	catB64 := wrapBase64(catBytes)
	catSHA := tap.GitBlobSHA1(catBytes)
	isCatalogGet := func(call fakeCall) bool {
		return !slices.Contains(call.args, "PUT") && len(call.args) > 0 && strings.Contains(call.args[len(call.args)-1], "contents/catalog.json")
	}

	alphaSpec := tap.ToolSpec{Repo: "fmind/alpha", Homepage: "https://example.com/alpha", Description: "Alpha CLI tool"}
	v1Bytes, err := tap.RenderCask("alpha", alphaSpec, "1.2.3", validHashes)
	if err != nil {
		t.Fatal(err)
	}
	v1B64 := wrapBase64(v1Bytes)
	v1SHA := tap.GitBlobSHA1(v1Bytes)

	v2Bytes, err := tap.RenderCask("alpha", alphaSpec, "2.0.0", altHashes)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("no-op when already at target SHA", func(t *testing.T) {
		t.Parallel()
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					t.Fatal("unexpected PUT on no-op")
				}
				return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, v1SHA, v1B64), nil, nil
			},
		}
		var stdout bytes.Buffer
		sha, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v1.2.3", Version: "1.2.3", Hashes: validHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep, Stdout: &stdout,
		})
		if cerr != nil || sha != "" || !strings.Contains(stdout.String(), "already at v1.2.3") {
			t.Fatalf("unexpected no-op: sha=%q stdout=%q err=%v", sha, stdout.String(), cerr)
		}
	})

	t.Run("refuses downgrade", func(t *testing.T) {
		t.Parallel()
		v10Bytes, err := tap.RenderCask("alpha", alphaSpec, "10.0.0", validHashes)
		if err != nil {
			t.Fatal(err)
		}
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				return fmt.Appendf(nil, `{"sha":"oldsha","content":%q}`, wrapBase64(v10Bytes)), nil, nil
			},
		}
		_, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v9.0.0", Version: "9.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "refusing to downgrade") {
			t.Fatalf("expected downgrade refusal, got %v", cerr)
		}
	})

	t.Run("refuses same-version hash replacement", func(t *testing.T) {
		t.Parallel()
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				return fmt.Appendf(nil, `{"sha":"otherblob","content":%q}`, v1B64), nil, nil
			},
		}
		_, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v1.2.3", Version: "1.2.3", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "replace hashes") {
			t.Fatalf("expected hash replacement refusal, got %v", cerr)
		}
	})

	t.Run("refuses commit when tool removed from catalog.json on main", func(t *testing.T) {
		t.Parallel()
		onlyBeta := []byte(`{"beta":{"repo":"fmind/beta","homepage":"https://example.com/beta","description":"Beta CLI tool"}}`)
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":"newcat","content":%q}`, wrapBase64(onlyBeta)), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					t.Fatal("unexpected PUT when tool removed from live catalog.json")
				}
				return nil, []byte("gh: Not Found (HTTP 404)"), errors.New("exit 1")
			},
		}
		_, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "catalog.json on main") {
			t.Fatalf("expected live catalog refusal, got %v", cerr)
		}
	})

	t.Run("refuses commit when tool spec changed in catalog.json on main", func(t *testing.T) {
		t.Parallel()
		changedAlpha := []byte(`{"alpha":{"repo":"fmind/alpha","homepage":"https://example.com/alpha","description":"Updated desc"}}`)
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":"newcat","content":%q}`, wrapBase64(changedAlpha)), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					t.Fatal("unexpected PUT when tool spec changed in live catalog.json")
				}
				return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, v1SHA, v1B64), nil, nil
			},
		}
		_, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "catalog.json on main") {
			t.Fatalf("expected live catalog spec drift refusal, got %v", cerr)
		}
	})

	t.Run("refuses commit when catalog.json missing on main", func(t *testing.T) {
		t.Parallel()
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return nil, []byte("gh: Not Found (HTTP 404)"), errors.New("exit 1")
				}
				t.Fatalf("unexpected call after missing catalog.json: %v", call.args)
				return nil, nil, nil
			},
		}
		_, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr == nil || !strings.Contains(cerr.Error(), "catalog.json") {
			t.Fatalf("expected missing catalog.json error, got %v", cerr)
		}
	})

	t.Run("allows commit when unrelated tool added to catalog.json on main", func(t *testing.T) {
		t.Parallel()
		withGamma := []byte(`{
  "alpha": {"repo":"fmind/alpha","homepage":"https://example.com/alpha","description":"Alpha CLI tool"},
  "beta": {"repo":"fmind/beta","homepage":"https://example.com/beta","description":"Beta CLI tool"},
  "gamma": {"repo":"fmind/gamma","homepage":"https://example.com/gamma","description":"Gamma CLI tool"}
}`)
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":"newcat","content":%q}`, wrapBase64(withGamma)), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					return []byte(`{"commit":{"sha":"sha789"}}`), nil, nil
				}
				return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, v1SHA, v1B64), nil, nil
			},
		}
		sha, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep, Stdout: io.Discard,
		})
		if cerr != nil || sha != "sha789" {
			t.Fatalf("Commit with unrelated catalog addition failed: sha=%q err=%v", sha, cerr)
		}
	})

	t.Run("creates new file on 404 with canonical cask content", func(t *testing.T) {
		t.Parallel()
		var putBody map[string]string
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					if uerr := json.Unmarshal(call.stdin, &putBody); uerr != nil {
						t.Fatal(uerr)
					}
					return []byte(`{"commit":{"sha":"abc123"}}`), nil, nil
				}
				return nil, []byte("gh: Not Found (HTTP 404)"), errors.New("exit 1")
			},
		}
		sha, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v1.2.3", Version: "1.2.3", Hashes: validHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep, Stdout: io.Discard,
		})
		if cerr != nil || sha != "abc123" {
			t.Fatalf("Commit 404 failed: sha=%q err=%v", sha, cerr)
		}
		if _, hasSHA := putBody["sha"]; hasSHA {
			t.Fatalf("expected no sha on create, got %v", putBody)
		}
		if putBody["branch"] != "main" || putBody["message"] != "chore(alpha): update to v1.2.3" {
			t.Fatalf("unexpected put body metadata: %v", putBody)
		}
		wantCatGET := []string{"api", "--", "repos/fmind/homebrew-tap/contents/catalog.json?ref=main"}
		wantGET := []string{"api", "--", "repos/fmind/homebrew-tap/contents/Casks/alpha.rb?ref=main"}
		wantPUT := []string{"api", "--method", "PUT", "--input", "-", "--", "repos/fmind/homebrew-tap/contents/Casks/alpha.rb"}
		if len(runner.calls) != 3 || !slices.Equal(runner.calls[0].args, wantCatGET) || !slices.Equal(runner.calls[1].args, wantGET) || !slices.Equal(runner.calls[2].args, wantPUT) {
			t.Fatalf("unexpected gh calls: %+v", runner.calls)
		}
		decoded, derr := base64.StdEncoding.DecodeString(putBody["content"])
		if derr != nil || !bytes.Equal(decoded, v1Bytes) {
			t.Fatalf("put content mismatch: err=%v", derr)
		}
	})

	t.Run("refuses non-main ref, tag mismatch, and exhausted 409 retries", func(t *testing.T) {
		t.Parallel()
		if _, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes, Ref: "refs/heads/feature",
		}); cerr == nil || !strings.Contains(cerr.Error(), "refs/heads/main") {
			t.Fatalf("expected non-main refusal, got %v", cerr)
		}
		if _, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "1.2.3", Hashes: altHashes, Ref: tap.RequiredRef,
		}); cerr == nil || !strings.Contains(cerr.Error(), "does not match version") {
			t.Fatalf("expected version mismatch refusal, got %v", cerr)
		}
		always409 := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					return nil, []byte("gh: conflict (HTTP 409)"), errors.New("exit 1")
				}
				return fmt.Appendf(nil, `{"sha":"sha-x","content":%q}`, v1B64), nil, nil
			},
		}
		if _, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: always409, Sleep: noSleep,
		}); cerr == nil || len(always409.calls) != 9 {
			t.Fatalf("expected 3 catalog+cask GET+PUT attempts (9 calls) on persistent 409, got calls=%d err=%v", len(always409.calls), cerr)
		}
	})

	t.Run("retries HTTP 409 by re-fetching latest blob SHA and sending canonical content", func(t *testing.T) {
		t.Parallel()
		getCount := 0
		var putSHAs []string
		var lastPutContent []byte
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					var body map[string]string
					if uerr := json.Unmarshal(call.stdin, &body); uerr != nil {
						t.Fatal(uerr)
					}
					putSHAs = append(putSHAs, body["sha"])
					decoded, derr := base64.StdEncoding.DecodeString(body["content"])
					if derr != nil {
						t.Fatal(derr)
					}
					lastPutContent = decoded
					if len(putSHAs) == 1 {
						return nil, []byte("gh: conflict (HTTP 409)"), errors.New("exit 1")
					}
					return []byte(`{"commit":{"sha":"def456"}}`), nil, nil
				}
				getCount++
				return fmt.Appendf(nil, `{"sha":"sha-%d","content":%q}`, getCount, v1B64), nil, nil
			},
		}
		sha, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr != nil || sha != "def456" || getCount != 2 {
			t.Fatalf("retry failed: sha=%q gets=%d err=%v", sha, getCount, cerr)
		}
		if !slices.Equal(putSHAs, []string{"sha-1", "sha-2"}) {
			t.Fatalf("PUT shas = %v, want [sha-1 sha-2]", putSHAs)
		}
		if !bytes.Equal(lastPutContent, v2Bytes) {
			t.Fatalf("PUT content mismatch")
		}
	})

	t.Run("fails closed on non-retryable HTTP 422", func(t *testing.T) {
		t.Parallel()
		putTries := 0
		runner := &fakeRunner{
			handler: func(call fakeCall) ([]byte, []byte, error) {
				if isCatalogGet(call) {
					return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, catSHA, catB64), nil, nil
				}
				if slices.Contains(call.args, "PUT") {
					putTries++
					return nil, []byte("gh: Unprocessable Entity (HTTP 422)"), errors.New("exit 1")
				}
				return fmt.Appendf(nil, `{"sha":%q,"content":%q}`, v1SHA, v1B64), nil, nil
			},
		}
		_, cerr := tap.Commit(t.Context(), tap.CommitOptions{
			Root: dir, Repo: "fmind/homebrew-tap", Tool: "alpha",
			Tag: "v2.0.0", Version: "2.0.0", Hashes: altHashes,
			Ref: tap.RequiredRef, Runner: runner, Sleep: noSleep,
		})
		if cerr == nil || putTries != 1 {
			t.Fatalf("expected 1 failed attempt on HTTP 422: tries=%d err=%v", putTries, cerr)
		}
	})
}

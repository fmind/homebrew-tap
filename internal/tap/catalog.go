package tap

import (
	"bytes"
	"cmp"
	"crypto/sha1" //nolint:gosec // Git blob object IDs are defined by Git's SHA-1 object format.
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	// RequiredRef is the only Git ref allowed to run cask updates.
	RequiredRef = "refs/heads/main"
	// DefaultReleaseBaseURL is the base URL for GitHub Release asset downloads.
	DefaultReleaseBaseURL = "https://github.com"

	maxMetadataBytes = 1 << 20
	maxArchiveBytes  = 256 << 20
)

var (
	toolNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	repoRE     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*/[A-Za-z0-9._-]+$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	caskVerRE  = regexp.MustCompile(`^  version "([0-9]+\.[0-9]+\.[0-9]+)"$`)
	caskHashRE = regexp.MustCompile(`^      sha256 "([0-9a-f]{64})"$`)
)

// ToolSpec defines one human-authorized tool entry in catalog.json.
type ToolSpec struct {
	Repo        string `json:"repo"`
	Homepage    string `json:"homepage"`
	Description string `json:"description"`
}

// Catalog maps each Homebrew cask name to its upstream metadata.
type Catalog map[string]ToolSpec

// TargetHashes holds the 4 platform archive SHA-256 digests for a Homebrew cask.
type TargetHashes struct {
	DarwinArm64 string
	DarwinAmd64 string
	LinuxArm64  string
	LinuxAmd64  string
}

// Validate checks that all 4 hashes are valid 64-character lowercase hex digests and pairwise distinct.
func (h TargetHashes) Validate() error {
	all := []string{h.DarwinArm64, h.DarwinAmd64, h.LinuxArm64, h.LinuxAmd64}
	seen := make(map[string]struct{}, 4)
	for _, digest := range all {
		if !IsValidSHA256(digest) {
			return fmt.Errorf("invalid sha256 digest %q", digest)
		}
		if _, dup := seen[digest]; dup {
			return errors.New("platform archive hashes must all be distinct")
		}
		seen[digest] = struct{}{}
	}
	return nil
}

// SemVer holds a strict MAJOR.MINOR.PATCH version without prerelease suffixes.
type SemVer struct {
	Major int
	Minor int
	Patch int
}

// Compare compares two semantic versions numerically.
func (v SemVer) Compare(other SemVer) int {
	if c := cmp.Compare(v.Major, other.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Minor, other.Minor); c != 0 {
		return c
	}
	return cmp.Compare(v.Patch, other.Patch)
}

// ParseSemVer parses a strict X.Y.Z semantic version string.
func ParseSemVer(raw string) (SemVer, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("invalid semantic version %q", raw)
	}
	var nums [3]int
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return SemVer{}, fmt.Errorf("invalid semantic version %q", raw)
		}
		n, err := strconv.ParseUint(part, 10, strconv.IntSize-1)
		if err != nil {
			return SemVer{}, fmt.Errorf("invalid semantic version %q", raw)
		}
		nums[i] = int(n)
	}
	return SemVer{Major: nums[0], Minor: nums[1], Patch: nums[2]}, nil
}

// ParseStableTag parses a strict vX.Y.Z release tag and returns the SemVer and stripped version string.
func ParseStableTag(tag string) (SemVer, string, error) {
	verStr, ok := strings.CutPrefix(tag, "v")
	if !ok {
		return SemVer{}, "", fmt.Errorf("invalid stable tag %q: missing v prefix", tag)
	}
	sv, err := ParseSemVer(verStr)
	if err != nil {
		return SemVer{}, "", fmt.Errorf("invalid stable tag %q: %w", tag, err)
	}
	return sv, verStr, nil
}

// IsValidSHA256 reports whether s is a 64-character lowercase hexadecimal SHA-256 digest.
func IsValidSHA256(s string) bool {
	return sha256RE.MatchString(s)
}

// IsValidRepo reports whether s is a valid GitHub owner/repo slug.
func IsValidRepo(s string) bool {
	if !repoRE.MatchString(s) {
		return false
	}
	_, slug, _ := strings.Cut(s, "/")
	return slug != "." && slug != ".."
}

// GitBlobSHA1 computes the canonical Git blob object SHA-1 digest for data.
func GitBlobSHA1(data []byte) string {
	h := sha1.New() //nolint:gosec // Git blob object IDs are defined by Git's SHA-1 object format.
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// LoadCatalog loads and validates catalog.json from rootFS.
func LoadCatalog(rootFS *os.Root) (Catalog, error) {
	data, err := readRegularFileBounded(rootFS, "catalog.json")
	if err != nil {
		return nil, fmt.Errorf("read catalog.json: %w", err)
	}
	return parseCatalogBytes(data)
}

func parseCatalogBytes(data []byte) (Catalog, error) {
	var cat Catalog
	if err := json.Unmarshal(data, &cat, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("decode catalog.json: %w", err)
	}
	if len(cat) == 0 {
		return nil, errors.New("catalog.json must declare at least one tool")
	}
	for tool, spec := range cat {
		if err := validateToolSpec(tool, spec); err != nil {
			return nil, fmt.Errorf("catalog.json %q: %w", tool, err)
		}
	}
	return cat, nil
}

// RenderCask renders the canonical declarative Homebrew Cask Ruby definition with trailing newline.
func RenderCask(tool string, spec ToolSpec, version string, hashes TargetHashes) ([]byte, error) {
	if err := validateToolSpec(tool, spec); err != nil {
		return nil, err
	}
	if _, err := ParseSemVer(version); err != nil {
		return nil, err
	}
	if err := hashes.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_, _ = fmt.Fprintf(&buf, "# This file was generated by update.yml. DO NOT EDIT.\ncask %q do\n  version %q\n\n", tool, version)
	writePlatformBlock(&buf, "on_macos", "darwin", spec.Repo, tool, hashes.DarwinArm64, hashes.DarwinAmd64)
	writePlatformBlock(&buf, "on_linux", "linux", spec.Repo, tool, hashes.LinuxArm64, hashes.LinuxAmd64)
	_, _ = fmt.Fprintf(&buf, `
  name "%s"
  desc "%s"
  homepage "%s"

  livecheck do
    skip "Auto-generated on release."
  end

  binary "%s"
  bash_completion "completions/%s.bash"
  fish_completion "completions/%s.fish"
  zsh_completion "completions/%s.zsh"

  zap :not_required
end
`,
		tool, spec.Description, spec.Homepage,
		tool, tool, tool, tool,
	)
	return buf.Bytes(), nil
}

func writePlatformBlock(buf *bytes.Buffer, block, osName, repo, tool, armHash, amdHash string) {
	_, _ = fmt.Fprintf(buf, "  %s do\n", block)
	_, _ = fmt.Fprintf(buf, "    on_arm do\n      sha256 %q\n      url \"https://github.com/%s/releases/download/v#{version}/%s_#{version}_%s_arm64.tar.gz\"\n    end\n", armHash, repo, tool, osName)
	_, _ = fmt.Fprintf(buf, "    on_intel do\n      sha256 %q\n      url \"https://github.com/%s/releases/download/v#{version}/%s_#{version}_%s_amd64.tar.gz\"\n    end\n", amdHash, repo, tool, osName)
	_, _ = buf.WriteString("  end\n")
}

// ParseCaskFields extracts the version and 4 ordered SHA-256 digests from a canonical cask file.
func ParseCaskFields(data []byte) (string, TargetHashes, error) {
	var version string
	hashes := make([]string, 0, 4)
	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if m := caskVerRE.FindStringSubmatch(line); m != nil {
			if version != "" {
				return "", TargetHashes{}, errors.New("duplicate version in cask")
			}
			version = m[1]
		} else if m := caskHashRE.FindStringSubmatch(line); m != nil {
			hashes = append(hashes, m[1])
		}
	}
	if version == "" || len(hashes) != 4 {
		return "", TargetHashes{}, fmt.Errorf("missing valid version or 4 sha256 digests (got version=%q, hashes=%d)", version, len(hashes))
	}
	if _, err := ParseSemVer(version); err != nil {
		return "", TargetHashes{}, err
	}
	th := TargetHashes{
		DarwinArm64: hashes[0],
		DarwinAmd64: hashes[1],
		LinuxArm64:  hashes[2],
		LinuxAmd64:  hashes[3],
	}
	if err := th.Validate(); err != nil {
		return "", TargetHashes{}, err
	}
	return version, th, nil
}

// ValidateCaskBytes verifies data matches the canonical declarative cask bytes for tool and spec without evaluating Ruby.
func ValidateCaskBytes(tool string, spec ToolSpec, data []byte) (string, TargetHashes, error) {
	version, hashes, err := ParseCaskFields(data)
	if err != nil {
		return "", TargetHashes{}, err
	}
	canonical, err := RenderCask(tool, spec, version, hashes)
	if err != nil {
		return "", TargetHashes{}, err
	}
	if !bytes.Equal(canonical, data) {
		return "", TargetHashes{}, fmt.Errorf("%s cask drifted from canonical declarative format", tool)
	}
	return version, hashes, nil
}

func validateToolSpec(tool string, spec ToolSpec) error {
	if !toolNameRE.MatchString(tool) {
		return fmt.Errorf("invalid tool name %q", tool)
	}
	if !IsValidRepo(spec.Repo) {
		return fmt.Errorf("invalid repo %q", spec.Repo)
	}
	u, err := url.Parse(spec.Homepage)
	if err != nil || u.Scheme != "https" || u.Host == "" || !isSafeRubyLiteral(spec.Homepage) {
		return fmt.Errorf("homepage must be a safe https URL, got %q", spec.Homepage)
	}
	if strings.TrimSpace(spec.Description) == "" || !isSafeRubyLiteral(spec.Description) {
		return fmt.Errorf("description must be non-empty and free of Ruby string metacharacters, got %q", spec.Description)
	}
	return nil
}

func isSafeRubyLiteral(s string) bool {
	if strings.ContainsAny(s, "\"\\#`$") {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func archiveURL(baseURL, repo, tool, version, target string) string {
	base := strings.TrimRight(baseURL, "/")
	return fmt.Sprintf("%s/%s/releases/download/v%s/%s_%s_%s.tar.gz", base, repo, version, tool, version, target)
}

func readRegularFileBounded(rootFS *os.Root, rel string) ([]byte, error) {
	info, err := rootFS.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", rel)
	}
	f, err := rootFS.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxMetadataBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", rel, maxMetadataBytes)
	}
	return data, nil
}

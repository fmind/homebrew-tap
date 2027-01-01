package tap

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"debug/elf"
	"debug/macho"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	maxTarEntries           = 256
	maxTarUncompressedBytes = 512 << 20
	maxTarStreamBytes       = maxTarUncompressedBytes + maxTarEntries*4096
)

var (
	errRedirectPolicy = errors.New("redirect policy violation")
	errBlockedIP      = errors.New("blocked non-public IP")

	blockedIPPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/32"),
		netip.MustParsePrefix("2001:2::/48"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fec0::/10"),
	}

	releaseTargets = []string{"darwin_arm64", "darwin_amd64", "linux_arm64", "linux_amd64"}
)

// VerifyOptions configures Verify.
type VerifyOptions struct {
	Root           string
	Tool           string
	Tag            string
	Ref            string
	GitHubOutput   string
	ReleaseBaseURL string
	HTTPClient     *http.Client
	Runner         Runner
	Sleep          func(context.Context, time.Duration) error
	Stdout         io.Writer
}

// VerifyResult contains the verified release tag, version, and 4 platform SHA-256 digests.
type VerifyResult struct {
	Skip    bool
	Tag     string
	Version string
	Hashes  TargetHashes
}

// Verify resolves the latest published stable release, downloads platform tarballs, verifies SLSA provenance, tar safety, binary architectures, and computes SHA-256 digests.
func Verify(ctx context.Context, opts VerifyOptions) (VerifyResult, error) {
	if opts.Ref != RequiredRef {
		return VerifyResult{}, fmt.Errorf("refusing to run verify outside %s (got %q)", RequiredRef, opts.Ref)
	}
	spec, err := loadToolFromRoot(opts.Root, opts.Tool)
	if err != nil {
		return VerifyResult{}, err
	}
	gh := newGHClient(opts.Runner)
	latest, err := gh.latestPublishedRelease(ctx, spec.Repo)
	if err != nil {
		return VerifyResult{}, err
	}
	tag, skip, err := resolveRequestedTag(opts.Tag, latest, opts.Stdout)
	if err != nil {
		return VerifyResult{}, err
	}
	if skip {
		res := VerifyResult{Skip: true}
		if werr := writeGitHubOutputs(opts.GitHubOutput, res); werr != nil {
			return VerifyResult{}, werr
		}
		return res, nil
	}
	_, version, err := ParseStableTag(tag)
	if err != nil {
		return VerifyResult{}, err
	}

	tmpDir, err := os.MkdirTemp("", "tap-verify-*")
	if err != nil {
		return VerifyResult{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmpRoot, err := os.OpenRoot(tmpDir)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open temp root: %w", err)
	}
	defer func() { _ = tmpRoot.Close() }()

	client := opts.HTTPClient
	if client == nil {
		client = newSecureHTTPClient()
		defer client.CloseIdleConnections()
	}
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = sleepContext
	}
	baseURL := opts.ReleaseBaseURL
	if baseURL == "" {
		baseURL = DefaultReleaseBaseURL
	}

	hashesByTarget := make(map[string]string, len(releaseTargets))
	for _, target := range releaseTargets {
		assetURL := archiveURL(baseURL, spec.Repo, opts.Tool, version, target)
		archiveName := fmt.Sprintf("%s_%s_%s.tar.gz", opts.Tool, version, target)
		archivePath := filepath.Join(tmpDir, archiveName)
		if derr := downloadWithRetries(ctx, client, sleepFn, assetURL, tmpRoot, archiveName); derr != nil {
			return VerifyResult{}, derr
		}
		digest, herr := sha256File(tmpRoot, archiveName)
		if herr != nil {
			return VerifyResult{}, herr
		}
		if aerr := gh.verifyAttestation(ctx, archivePath, archiveName, digest, spec.Repo, tag); aerr != nil {
			return VerifyResult{}, aerr
		}
		if terr := verifyTarGzArchive(tmpRoot, archiveName, opts.Tool, target); terr != nil {
			return VerifyResult{}, terr
		}
		hashesByTarget[target] = digest
	}

	th := TargetHashes{
		DarwinArm64: hashesByTarget["darwin_arm64"],
		DarwinAmd64: hashesByTarget["darwin_amd64"],
		LinuxArm64:  hashesByTarget["linux_arm64"],
		LinuxAmd64:  hashesByTarget["linux_amd64"],
	}
	if verr := th.Validate(); verr != nil {
		return VerifyResult{}, verr
	}

	res := VerifyResult{
		Skip:    false,
		Tag:     tag,
		Version: version,
		Hashes:  th,
	}
	if werr := writeGitHubOutputs(opts.GitHubOutput, res); werr != nil {
		return VerifyResult{}, werr
	}
	return res, nil
}

func loadToolFromRoot(root, tool string) (ToolSpec, error) {
	if root == "" {
		root = "."
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return ToolSpec{}, fmt.Errorf("open repo root %q: %w", root, err)
	}
	defer func() { _ = rootFS.Close() }()
	cat, err := LoadCatalog(rootFS)
	if err != nil {
		return ToolSpec{}, err
	}
	spec, ok := cat[tool]
	if !ok {
		return ToolSpec{}, fmt.Errorf("unsupported tool %q", tool)
	}
	return spec, nil
}

func resolveRequestedTag(requested, latest string, stdout io.Writer) (tag string, skip bool, err error) {
	if requested == "" {
		return latest, false, nil
	}
	reqVer, _, perr := ParseStableTag(requested)
	if perr != nil {
		return "", false, perr
	}
	latestVer, _, lerr := ParseStableTag(latest)
	if lerr != nil {
		return "", false, lerr
	}
	cmpRes := reqVer.Compare(latestVer)
	if cmpRes < 0 {
		if stdout != nil {
			_, _ = fmt.Fprintf(stdout, "skipping non-latest tag %s (latest is %s)\n", requested, latest)
		}
		return "", true, nil
	}
	if cmpRes > 0 {
		return "", false, fmt.Errorf("requested tag %s is newer than latest published release %s", requested, latest)
	}
	return requested, false, nil
}

func newSecureHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           pinnedPublicDialContext(dialer),
		ForceAttemptHTTP2:     true,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Timeout:       120 * time.Second,
		Transport:     transport,
		CheckRedirect: checkGitHubRedirect,
	}
}

func checkGitHubRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("%w: too many redirects", errRedirectPolicy)
	}
	if err := validateGitHubAssetURL(req.URL); err != nil {
		return fmt.Errorf("%w: %w", errRedirectPolicy, err)
	}
	return nil
}

func validateGitHubAssetURL(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("refusing non-https redirect to %q", u.String())
	}
	if u.User != nil {
		return fmt.Errorf("refusing URL with userinfo %q", u.Host)
	}
	port := u.Port()
	if port != "" && port != "443" {
		return fmt.Errorf("refusing non-443 port %q", port)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com") {
		return fmt.Errorf("refusing redirect to unapproved host %q", host)
	}
	return nil
}

func pinnedPublicDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, rawIP := range ips {
			if !isPublicIP(rawIP) {
				return nil, fmt.Errorf("%w: %s resolved to %s", errBlockedIP, host, rawIP)
			}
		}
		var firstErr error
		for _, rawIP := range ips {
			ip := rawIP.Unmap()
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			if firstErr == nil {
				firstErr = derr
			}
		}
		return nil, firstErr
	}
}

func isPublicIP(raw netip.Addr) bool {
	if !raw.IsValid() || raw.Zone() != "" {
		return false
	}
	ip := raw.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, pfx := range blockedIPPrefixes {
		if pfx.Contains(ip) {
			return false
		}
	}
	return true
}

func downloadWithRetries(ctx context.Context, client *http.Client, sleepFn func(context.Context, time.Duration) error, assetURL string, tmpRoot *os.Root, archiveName string) error {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		retryable, err := downloadOnce(ctx, client, assetURL, tmpRoot, archiveName)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable || attempt == 3 {
			return lastErr
		}
		if serr := sleepFn(ctx, time.Duration(attempt*2)*time.Second); serr != nil {
			return serr
		}
	}
	return lastErr
}

func downloadOnce(ctx context.Context, client *http.Client, assetURL string, tmpRoot *os.Root, archiveName string) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("build request for %s: %w", assetURL, err)
	}
	if req.URL.Scheme != "https" {
		return false, fmt.Errorf("refusing non-https download URL %q", assetURL)
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectPolicy) || errors.Is(err, errBlockedIP) || ctx.Err() != nil {
			return false, fmt.Errorf("download %s: %w", assetURL, err)
		}
		return true, fmt.Errorf("download %s: %w", assetURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("download %s: HTTP %d", assetURL, resp.StatusCode)
	}
	out, err := tmpRoot.Create(archiveName)
	if err != nil {
		return false, fmt.Errorf("create %s: %w", archiveName, err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(resp.Body, maxArchiveBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return ctx.Err() == nil, fmt.Errorf("read %s: %w", assetURL, copyErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close %s: %w", archiveName, closeErr)
	}
	if n > maxArchiveBytes {
		return false, fmt.Errorf("archive %s exceeds %d byte limit", assetURL, maxArchiveBytes)
	}
	return false, nil
}

type tarScanState struct {
	required   map[string]bool
	seenFolded map[string]struct{}
	totalBytes uint64
}

type boundedReader struct {
	r         io.Reader
	remaining int64
	limit     int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("decompressed stream exceeds %d byte limit", b.limit)
		}
		if err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("decompressed stream exceeds %d byte limit", b.limit)
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func verifyTarGzArchive(tmpRoot *os.Root, archiveName, tool, target string) error {
	f, err := tmpRoot.Open(archiveName)
	if err != nil {
		return fmt.Errorf("open archive %s: %w", archiveName, err)
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReader(f)
	gzr, err := gzip.NewReader(br)
	if err != nil {
		return fmt.Errorf("open gzip %s: %w", archiveName, err)
	}
	defer func() { _ = gzr.Close() }()
	gzr.Multistream(false)

	limited := &boundedReader{r: gzr, remaining: maxTarStreamBytes, limit: maxTarStreamBytes}
	tr := tar.NewReader(limited)
	state := &tarScanState{
		required: map[string]bool{
			tool:                                     false,
			fmt.Sprintf("completions/%s.bash", tool): false,
			fmt.Sprintf("completions/%s.zsh", tool):  false,
			fmt.Sprintf("completions/%s.fish", tool): false,
		},
		seenFolded: make(map[string]struct{}),
	}

	for entryCount := 1; ; entryCount++ {
		hdr, nerr := tr.Next()
		if errors.Is(nerr, io.EOF) {
			break
		}
		if nerr != nil {
			return fmt.Errorf("read tar %s: %w", archiveName, nerr)
		}
		if entryCount > maxTarEntries {
			return fmt.Errorf("tar %s exceeds %d entry limit", archiveName, maxTarEntries)
		}
		if perr := processTarEntry(tmpRoot, tr, hdr, state, archiveName, tool, target); perr != nil {
			return perr
		}
	}
	if derr := drainGzipTrailer(limited, br, archiveName); derr != nil {
		return derr
	}
	return checkRequiredMembers(state.required, archiveName)
}

func drainGzipTrailer(limited *boundedReader, br *bufio.Reader, archiveName string) error {
	var buf [4096]byte
	for {
		n, err := limited.Read(buf[:])
		for _, b := range buf[:n] {
			if b != 0 {
				return fmt.Errorf("non-zero trailing decompressed bytes in %s", archiveName)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("verify gzip trailer for %s: %w", archiveName, err)
		}
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing bytes or multi-stream data in %s", archiveName)
	}
	return nil
}

func processTarEntry(tmpRoot *os.Root, tr *tar.Reader, hdr *tar.Header, state *tarScanState, archiveName, tool, target string) error {
	clean, verr := validateTarHeader(hdr, archiveName)
	if verr != nil {
		return verr
	}
	if hdr.Typeflag == tar.TypeDir && clean == "." {
		return nil
	}
	folded := strings.ToLower(clean)
	if _, dup := state.seenFolded[folded]; dup {
		return fmt.Errorf("duplicate or case-colliding tar member %q in %s", hdr.Name, archiveName)
	}
	state.seenFolded[folded] = struct{}{}

	if hdr.Typeflag == tar.TypeDir {
		return nil
	}
	if hdr.Size < 0 {
		return fmt.Errorf("negative size for tar member %q in %s", hdr.Name, archiveName)
	}
	sizeU := uint64(hdr.Size)
	if sizeU > maxTarUncompressedBytes-state.totalBytes {
		return fmt.Errorf("tar %s exceeds %d byte uncompressed limit", archiveName, maxTarUncompressedBytes)
	}
	state.totalBytes += sizeU

	if _, needed := state.required[clean]; needed {
		if hdr.Size == 0 {
			return fmt.Errorf("empty required member %s in %s", clean, archiveName)
		}
		state.required[clean] = true
	}
	if clean == tool {
		return verifyTarBinaryArch(tmpRoot, tr, archiveName, tool, target)
	}
	return nil
}

func checkRequiredMembers(required map[string]bool, archiveName string) error {
	var missing []string
	for name, ok := range required {
		if !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("missing %v in %s", missing, archiveName)
	}
	return nil
}

func validateTarHeader(hdr *tar.Header, archiveName string) (string, error) {
	if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
		return "", fmt.Errorf("disallowed tar member type %q (%d) in %s", hdr.Name, hdr.Typeflag, archiveName)
	}
	if hdr.Name == "" || strings.ContainsAny(hdr.Name, "\\:") || strings.HasPrefix(hdr.Name, "/") || hasControlByte(hdr.Name) {
		return "", fmt.Errorf("disallowed tar path %q in %s", hdr.Name, archiveName)
	}
	if hdr.Typeflag == tar.TypeReg && (strings.HasSuffix(hdr.Name, "/") || strings.HasSuffix(hdr.Name, "/.")) {
		return "", fmt.Errorf("disallowed trailing slash on regular tar member %q in %s", hdr.Name, archiveName)
	}
	clean := path.Clean(hdr.Name)
	if clean == ".." || strings.HasPrefix(clean, "../") || slicesContainsDotDot(hdr.Name) {
		return "", fmt.Errorf("disallowed traversal tar path %q in %s", hdr.Name, archiveName)
	}
	if clean == "." && hdr.Typeflag != tar.TypeDir {
		return "", fmt.Errorf("disallowed tar path %q in %s", hdr.Name, archiveName)
	}
	return clean, nil
}

func verifyTarBinaryArch(tmpRoot *os.Root, r io.Reader, archiveName, tool, target string) error {
	const tmpBinName = ".inspect-bin"
	tmpBin, err := tmpRoot.Create(tmpBinName)
	if err != nil {
		return fmt.Errorf("create temp binary file: %w", err)
	}
	defer func() {
		_ = tmpBin.Close()
		_ = tmpRoot.Remove(tmpBinName)
	}()
	n, err := io.Copy(tmpBin, io.LimitReader(r, maxTarUncompressedBytes+1))
	if err != nil {
		return fmt.Errorf("extract %s from %s: %w", tool, archiveName, err)
	}
	if n > maxTarUncompressedBytes {
		return fmt.Errorf("binary %s in %s exceeds %d byte limit", tool, archiveName, maxTarUncompressedBytes)
	}

	switch target {
	case "darwin_arm64":
		return checkMachOCPU(tmpBin, archiveName, tool, macho.CpuArm64)
	case "darwin_amd64":
		return checkMachOCPU(tmpBin, archiveName, tool, macho.CpuAmd64)
	case "linux_arm64":
		return checkELFMachine(tmpBin, archiveName, tool, elf.EM_AARCH64)
	case "linux_amd64":
		return checkELFMachine(tmpBin, archiveName, tool, elf.EM_X86_64)
	default:
		return fmt.Errorf("unsupported target %q", target)
	}
}

func checkMachOCPU(f io.ReaderAt, archiveName, tool string, want macho.Cpu) error {
	mf, err := macho.NewFile(f)
	if err != nil {
		return fmt.Errorf("invalid Mach-O binary %s in %s: %w", tool, archiveName, err)
	}
	defer func() { _ = mf.Close() }()
	if mf.Magic != macho.Magic64 || mf.Type != macho.TypeExec || mf.Cpu != want {
		return fmt.Errorf("Mach-O header (magic=0x%x type=%s cpu=%s) for %s in %s does not match 64-bit %s executable", mf.Magic, mf.Type, mf.Cpu, tool, archiveName, want)
	}
	return nil
}

func checkELFMachine(f io.ReaderAt, archiveName, tool string, want elf.Machine) error {
	ef, err := elf.NewFile(f)
	if err != nil {
		return fmt.Errorf("invalid ELF binary %s in %s: %w", tool, archiveName, err)
	}
	defer func() { _ = ef.Close() }()
	validType := ef.Type == elf.ET_EXEC || ef.Type == elf.ET_DYN
	validABI := ef.OSABI == elf.ELFOSABI_NONE || ef.OSABI == elf.ELFOSABI_LINUX
	if ef.Class != elf.ELFCLASS64 || ef.Data != elf.ELFDATA2LSB || !validType || !validABI || ef.Machine != want {
		return fmt.Errorf("ELF header (class=%s data=%s type=%s abi=%s machine=%s) for %s in %s does not match Linux LE 64-bit %s", ef.Class, ef.Data, ef.Type, ef.OSABI, ef.Machine, tool, archiveName, want)
	}
	return nil
}

func hasControlByte(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func slicesContainsDotDot(name string) bool {
	for part := range strings.SplitSeq(name, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func sha256File(tmpRoot *os.Root, archiveName string) (string, error) {
	f, err := tmpRoot.Open(archiveName)
	if err != nil {
		return "", fmt.Errorf("open %s for hashing: %w", archiveName, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", archiveName, err)
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if !IsValidSHA256(digest) {
		return "", fmt.Errorf("unexpected digest %q for %s", digest, archiveName)
	}
	return digest, nil
}

func writeGitHubOutputs(outputPath string, res VerifyResult) error {
	if outputPath == "" {
		return nil
	}
	outRoot, err := os.OpenRoot(filepath.Dir(outputPath))
	if err != nil {
		return fmt.Errorf("open github output dir for %q: %w", outputPath, err)
	}
	defer func() { _ = outRoot.Close() }()
	f, err := outRoot.OpenFile(filepath.Base(outputPath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open github output %q: %w", outputPath, err)
	}
	var writeErr error
	if res.Skip {
		_, writeErr = fmt.Fprintln(f, "skip=true")
	} else {
		_, writeErr = fmt.Fprintf(
			f,
			"skip=false\ntag=%s\nversion=%s\nhash_darwin_arm64=%s\nhash_darwin_amd64=%s\nhash_linux_arm64=%s\nhash_linux_amd64=%s\n",
			res.Tag, res.Version, res.Hashes.DarwinArm64, res.Hashes.DarwinAmd64, res.Hashes.LinuxArm64, res.Hashes.LinuxAmd64,
		)
	}
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write github output %q: %w", outputPath, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close github output %q: %w", outputPath, closeErr)
	}
	return nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

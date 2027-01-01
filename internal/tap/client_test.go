package tap

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSecureHTTPClientRedirectPolicy(t *testing.T) {
	t.Parallel()

	client := newSecureHTTPClient()
	if client.Timeout <= 0 {
		t.Fatal("expected positive HTTP client timeout")
	}

	allowed := []*url.URL{
		{Scheme: "https", Host: "github.com"},
		{Scheme: "https", Host: "github.com:443"},
		{Scheme: "https", Host: "release-assets.githubusercontent.com"},
		{Scheme: "https", Host: "objects.githubusercontent.com:443"},
	}
	for _, u := range allowed {
		req := &http.Request{URL: u}
		if err := client.CheckRedirect(req, []*http.Request{req}); err != nil {
			t.Errorf("CheckRedirect(%s) = %v, want nil", u, err)
		}
	}

	denied := []struct {
		name string
		u    *url.URL
		want string
	}{
		{name: "http downgrade", u: &url.URL{Scheme: "http", Host: "github.com"}, want: "non-https"},
		{name: "unapproved host", u: &url.URL{Scheme: "https", Host: "evil.example"}, want: "unapproved host"},
		{name: "suffix spoof host", u: &url.URL{Scheme: "https", Host: "evilgithubusercontent.com"}, want: "unapproved host"},
		{name: "non-443 port", u: &url.URL{Scheme: "https", Host: "github.com:8443"}, want: "non-443 port"},
		{name: "userinfo present", u: &url.URL{Scheme: "https", User: url.User("attacker"), Host: "github.com"}, want: "userinfo"},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := &http.Request{URL: tc.u}
			err := client.CheckRedirect(req, []*http.Request{req})
			if !errors.Is(err, errRedirectPolicy) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CheckRedirect(%s) = %v, want errRedirectPolicy containing %q", tc.u, err, tc.want)
			}
		})
	}

	ten := make([]*http.Request, 10)
	okReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "github.com"}}
	if err := client.CheckRedirect(okReq, ten); !errors.Is(err, errRedirectPolicy) || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("expected too many redirects errRedirectPolicy, got %v", err)
	}
}

func TestIsPublicIP(t *testing.T) {
	t.Parallel()

	for _, pub := range []string{"140.82.121.4", "185.199.108.133", "2606:50c0:8000::153"} {
		if !isPublicIP(netip.MustParseAddr(pub)) {
			t.Errorf("isPublicIP(%s) = false, want true", pub)
		}
	}
	for _, blocked := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "198.18.0.1", "0.0.0.0",
		"0.0.0.1", "192.0.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1",
		"::1", "::1.2.3.4", "::ffff:127.0.0.1", "::ffff:0:1.2.3.4",
		"fe80::1", "fe80::1%eth0", "fc00::1", "fec0::1",
		"64:ff9b::140.82.121.4", "64:ff9b:1::1", "100::1",
		"2001::1", "2001:2::1", "2001:10::1", "2001:20::1", "2001:db8::1", "2002:c000:0201::",
	} {
		if isPublicIP(netip.MustParseAddr(blocked)) {
			t.Errorf("isPublicIP(%s) = true, want false", blocked)
		}
	}
	if isPublicIP(netip.Addr{}) {
		t.Error("isPublicIP(invalid) = true, want false")
	}
}

func TestParseUpdateWorkflowToolOptionsYAMLForms(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		yaml    string
		want    []string
		wantErr string
	}{
		{
			name: "standard indented block sequence with unrelated tool key before on",
			yaml: `name: Update
env:
  tool:
    options:
      - wrong
on:
  workflow_dispatch:
    inputs:
      tool:
        required: true
        type: choice
        options:
          - bf # brain
          - "fmind"
          - 'supagents'
`,
			want: []string{"bf", "fmind", "supagents"},
		},
		{
			name: "flush indented sequence",
			yaml: `on:
  workflow_dispatch:
    inputs:
      tool:
        options:
        - alpha
        - beta
      tag:
        type: string
`,
			want: []string{"alpha", "beta"},
		},
		{
			name: "flow list with inline comment",
			yaml: `on:
  workflow_dispatch:
    inputs:
      tool:
        options: [alpha, "beta"] # tools
`,
			want: []string{"alpha", "beta"},
		},
		{
			name: "unrelated tool block only fails closed",
			yaml: `jobs:
  build:
    tool:
      options:
        - alpha
`,
			wantErr: "missing workflow_dispatch inputs.tool.options",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseUpdateWorkflowToolOptions(tc.yaml)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSleepContext(t *testing.T) {
	t.Parallel()

	if err := sleepContext(t.Context(), time.Millisecond); err != nil {
		t.Fatalf("sleepContext short duration failed: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sleepContext(ctx, time.Hour); err == nil {
		t.Fatal("expected canceled context error")
	}
}

func TestDownloadBoundariesAndSSRFDialer(t *testing.T) {
	t.Parallel()

	tmpRoot, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tmpRoot.Close() })

	t.Run("secure client blocks loopback without retrying", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		sleeps := 0
		err := downloadWithRetries(t.Context(), newSecureHTTPClient(), func(context.Context, time.Duration) error {
			sleeps++
			return nil
		}, srv.URL+"/file.tar.gz", tmpRoot, "loopback.tar.gz")
		if !errors.Is(err, errBlockedIP) || sleeps != 0 {
			t.Fatalf("err=%v sleeps=%d, want errBlockedIP with 0 retries", err, sleeps)
		}
	})

	t.Run("redirect policy violation is not retried", func(t *testing.T) {
		t.Parallel()
		hits := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			http.Redirect(w, r, "http://evil.example/a.tar.gz", http.StatusFound)
		}))
		t.Cleanup(srv.Close)

		client := srv.Client()
		client.CheckRedirect = checkGitHubRedirect
		err := downloadWithRetries(t.Context(), client, func(context.Context, time.Duration) error {
			t.Fatal("unexpected retry sleep on redirect policy error")
			return nil
		}, srv.URL+"/file.tar.gz", tmpRoot, "redir.tar.gz")
		if !errors.Is(err, errRedirectPolicy) || hits != 1 {
			t.Fatalf("err=%v hits=%d, want errRedirectPolicy with 1 hit", err, hits)
		}
	})

	t.Run("404 is not retried and 503 exhausts 3 attempts", func(t *testing.T) {
		t.Parallel()
		hits404 := 0
		srv404 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits404++
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(srv404.Close)
		if err := downloadWithRetries(t.Context(), srv404.Client(), func(context.Context, time.Duration) error {
			t.Fatal("unexpected sleep on 404")
			return nil
		}, srv404.URL+"/missing.tar.gz", tmpRoot, "404.tar.gz"); err == nil || hits404 != 1 {
			t.Fatalf("404 err=%v hits=%d, want error with 1 hit", err, hits404)
		}

		hits503 := 0
		sleeps := 0
		srv503 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits503++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv503.Close)
		if err := downloadWithRetries(t.Context(), srv503.Client(), func(context.Context, time.Duration) error {
			sleeps++
			return nil
		}, srv503.URL+"/flaky.tar.gz", tmpRoot, "503.tar.gz"); err == nil || hits503 != 3 || sleeps != 2 {
			t.Fatalf("503 err=%v hits=%d sleeps=%d, want 3 hits and 2 sleeps", err, hits503, sleeps)
		}
	})

	t.Run("validateTarHeader rejects regular file with trailing slash", func(t *testing.T) {
		t.Parallel()
		if _, err := validateTarHeader(&tar.Header{Name: "alpha/", Typeflag: tar.TypeReg}, "a.tar.gz"); err == nil || !strings.Contains(err.Error(), "trailing slash") {
			t.Fatalf("expected trailing slash error, got %v", err)
		}
	})
}

func TestBoundedReader(t *testing.T) {
	t.Parallel()

	t.Run("allows exact byte limit", func(t *testing.T) {
		t.Parallel()
		r := &boundedReader{r: strings.NewReader("abcde"), remaining: 5, limit: 5}
		got, err := io.ReadAll(r)
		if err != nil || string(got) != "abcde" {
			t.Fatalf("ReadAll = %q, %v; want %q, nil", string(got), err, "abcde")
		}
	})

	t.Run("rejects stream exceeding limit by one byte", func(t *testing.T) {
		t.Parallel()
		r := &boundedReader{r: strings.NewReader("abcdef"), remaining: 5, limit: 5}
		buf := make([]byte, 3)
		n, err := r.Read(buf)
		if err != nil || n != 3 || string(buf[:n]) != "abc" {
			t.Fatalf("first Read = %d, %v", n, err)
		}
		n, err = r.Read(buf)
		if err != nil || n != 2 || string(buf[:n]) != "de" {
			t.Fatalf("second Read = %d, %v", n, err)
		}
		if _, err = r.Read(buf); err == nil || !strings.Contains(err.Error(), "exceeds 5 byte limit") {
			t.Fatalf("third Read err = %v, want exceeds 5 byte limit", err)
		}
	})
}

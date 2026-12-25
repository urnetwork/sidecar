//go:build !ios_extension && !sidecar_http && !js

// Network-free public source controls. None of the fixtures opens a
// connection, follows a redirect or requests real Git data.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestProgramImportProviderRefs(t *testing.T) {
	frame := func(line string) string { return fmt.Sprintf("%04x%s", len(line)+4, line) }
	first, second, tag := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	prefix := frame("# service=git-upload-pack\n") + "0000" + frame(first+" HEAD\x00symref=HEAD:refs/heads/main\n")
	branch := frame(second + " refs/heads/dev/next\n")
	release := frame(tag+" refs/tags/release\n") + frame(first+" refs/tags/release^{}\n")
	advert := prefix + branch + release + "0000"
	for ref, want := range map[string]string{"": first, "dev/next": second, "refs/heads/dev/next": second, "release": first} {
		got, err := programImportAdvertised([]byte(advert), ref)
		if err != nil || got != want {
			t.Fatalf("ref %q returned %q, %v", ref, got, err)
		}
	}
	for _, test := range []struct{ advert, ref string }{
		{advert: advert, ref: "missing"},
		{advert: advert, ref: "../dev"},
		{advert: prefix + branch + branch + "0000", ref: "dev/next"},
		{advert: prefix + branch + frame(tag+" refs/tags/dev/next\n") + "0000", ref: "dev/next"},
		{advert: prefix + frame(second+" refs/heads/dev\x00capability\n") + "0000", ref: "dev"},
		{advert: advert + "0000", ref: ""},
		{advert: prefix + "0007", ref: ""},
		{advert: prefix + "0001", ref: ""},
		{advert: prefix, ref: ""},
		{advert: prefix + "ffff", ref: ""},
		{advert: strings.Replace(prefix, first, strings.Repeat("0", 40), 1) + "0000", ref: ""},
	} {
		if got, err := programImportAdvertised([]byte(test.advert), test.ref); err == nil || got != "" {
			t.Fatal("accepted ambiguous or incomplete Git advertisement")
		}
	}
}

func TestProgramImportProviderArchive(t *testing.T) {
	pin := strings.Repeat("a", 40)
	for _, test := range []struct{ repo, host, path, root string }{
		{
			repo: "https://github.com/team/review.git",
			host: "codeload.github.com",
			path: "/team/review/tar.gz/" + pin,
			root: "review-" + pin,
		},
		{
			repo: "https://gitlab.com/team/review",
			host: "gitlab.com",
			path: "/team/review/-/archive/" + pin + "/review-" + pin + ".tar.gz",
			root: "review-" + pin,
		},
		{
			repo: "https://bitbucket.org/team/review",
			host: "bitbucket.org",
			path: "/team/review/get/" + pin + ".tar.gz",
			root: "team-review-" + pin[:12],
		},
		{
			repo: "https://codeberg.org/team/review",
			host: "codeberg.org",
			path: "/team/review/archive/" + pin + ".tar.gz",
			root: "review",
		},
		{
			repo: "https://forge.example/team/sub/review.git",
			host: "forge.example",
			path: "/team/sub/review/archive/" + pin + ".tar.gz",
			root: "review",
		},
	} {
		target, root, err := programImportArchiveURL(test.repo, pin)
		if err != nil || target.String() != "https://"+test.host+test.path || root != test.root {
			t.Fatal(target, root, err)
		}
		if _, _, err := programImportArchiveURL(test.repo, "main"); err == nil {
			t.Fatal("mutable archive")
		}
	}
	for _, repo := range []string{"file:///repo.git", "https://me@forge.example/team/review.git", "https://127.0.0.1/a.git",
		"https://forge.example:443/p.git", "https://forge.example/a.git?key=secret", "https://forge.example/../p.git", "team/review@branch", "https://forge.example/skills.zip"} {
		if _, _, err := programImportArchiveURL(repo, pin); err == nil {
			t.Fatalf("accepted %q", repo)
		}
	}
}

// A response with deliberately untrusted headers and an observable close.
type testProgramImportResponse struct {
	code     int
	encoding string
	closed   bool
	io.Reader
}

func (self *testProgramImportResponse) Close() error {
	self.closed = true
	return nil
}

func (self *testProgramImportResponse) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != "forge.example" || request.Header.Get("Cookie") != "" || request.Header.Get("Authorization") != "" {
		return nil, errors.New("credential or destination changed")
	}
	header := http.Header{"Location": []string{"https://elsewhere.example/"}}
	if self.encoding != "" {
		header.Set("Content-Encoding", self.encoding)
	}
	return &http.Response{StatusCode: self.code, ContentLength: -1, Header: header, Body: self}, nil
}

func TestProgramImportProviderTransport(t *testing.T) {
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://forge.example/archive.tgz", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		code     int
		encoding string
		limit    int64
		ok       bool
	}{
		{code: 200, encoding: "", limit: 5, ok: true},
		{code: 200, encoding: "identity", limit: 5, ok: true},
		{code: 200, encoding: "gzip", limit: 5, ok: false},
		{code: 200, encoding: "", limit: 4, ok: false},
		{code: 302, encoding: "", limit: 5, ok: false},
		{code: 403, encoding: "", limit: 5, ok: false},
	} {
		exchange := &testProgramImportResponse{code: test.code, encoding: test.encoding, Reader: strings.NewReader("proof")}
		data, err := programImportResponse(exchange, request, test.limit)
		if test.ok != (err == nil) || test.ok && string(data) != "proof" || !exchange.closed {
			t.Fatal(test, err, exchange.closed)
		}
	}
	for _, address := range []string{"http://forge.example", "https://localhost", "https://user@forge.example", "https://forge.example:8443"} {
		target, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readProgramImportPublic(context.Background(), &testProgramImportDeniedSession{}, target, 5, 1024); !errors.Is(err, ErrProgramImportTree) {
			t.Fatal(address, err)
		}
	}
}

// A lookup or dial would panic. The address guard must run first.
type testProgramImportDeniedSession struct{ FetchSession }

// A session whose lookup, or whose dial once the lookup answered, fails with refusal.
type testProgramImportCutSession struct {
	FetchSession
	refusal  error
	resolved bool
}

// A documentation address once resolved is set, else the refusal.
func (self *testProgramImportCutSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if self.resolved {
		return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
	}
	return nil, self.refusal
}

// The refusal.
func (self *testProgramImportCutSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return nil, self.refusal
}

// An exit that stops carrying a read is told as itself; what the egress refuses of the source is the source's.
func TestProgramImportPublicCut(t *testing.T) {
	target, err := url.Parse("https://forge.example/fixtures/folding.git/info/refs")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []SidecarEgressCode{SidecarEgressCodeTimeout, SidecarEgressCodeUnreachable, SidecarEgressCodeUnavailable} {
		for _, resolved := range []bool{false, true} {
			refusal := sidecarEgressRefusal(code, nil, "the exit is gone")
			if _, err := readProgramImportPublic(t.Context(), &testProgramImportCutSession{refusal: refusal, resolved: resolved}, target, 5, 1024); err != error(refusal) {
				t.Fatal(code, resolved, err)
			}
		}
	}
	for _, code := range []SidecarEgressCode{SidecarEgressCodeNoSuchHost, SidecarEgressCodeAddressRefused, SidecarEgressCodeNameRefused, SidecarEgressCodePortRefused} {
		refusal := sidecarEgressRefusal(code, nil, "the source has no address to dial")
		if _, err := readProgramImportPublic(t.Context(), &testProgramImportCutSession{refusal: refusal}, target, 5, 1024); err != ErrProgramImportTree {
			t.Fatal(code, err)
		}
	}
}

func TestProgramImportProviderCommitList(t *testing.T) {
	first, next := strings.Repeat("d", 40), strings.Repeat("e", 40)
	source, err := parseImportSource("fixtures/folding")
	if err != nil {
		t.Fatal(err)
	}
	target, err := programImportCompareURL(source.address, first, next)
	if err != nil || target.String() != "https://api.github.com/repos/fixtures/folding/compare/"+first+"..."+next {
		t.Fatal(target, err)
	}
	data := fmt.Sprintf(`{"base_commit":{"sha":"%s"},"total_commits":1,"commits":[{"sha":"%s","commit":{"author":{"name":"Fixture","date":"2026-12-18T12:00:00Z"},"message":"Verified revision"}}]}`, first, next)
	list, err := programImportComparison([]byte(data), source, first, next, 1)
	if err != nil || len(list) != 1 || list[0].Date != "2026-12-18" || list[0].Commit != next || list[0].Author != "Fixture" {
		t.Fatal(list, err)
	}
	for _, bad := range []string{strings.Replace(data, "commits\":1", "commits\":2", 1), strings.Replace(data, next, first, 1),
		strings.Replace(data, "2026-12-18", "2030-15-00", 1), strings.Replace(data, first, next, 1), strings.Replace(data, "Fixture", "x\\u0000", 1)} {
		if _, err := programImportComparison([]byte(bad), source, first, next, 1); err == nil {
			t.Fatal("accepted incomplete comparison")
		}
	}
}

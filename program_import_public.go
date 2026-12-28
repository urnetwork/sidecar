//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Read-only personal detection. These requests use no Git client,
// credential store, environment proxy, cookie jar or working directory.
package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// A host's refusal of a request that carries no credential.
var errProgramImportClosed = fmt.Errorf("%w: the host answers a signed-in reader alone", ErrProgramImportTree)

// Caller URLs have no query. Only a known host adapter adds one after
// validation, e.g. Git's fixed discovery service. Even a redirect to
// another public address needs a new review, so never follow one.
func (self *programImportOwner) readPublic(ctx context.Context, target *url.URL, limit int64) ([]byte, error) {
	if err := self.reviewing(ctx); err != nil {
		return nil, err
	}
	if target == nil || limit <= 0 || limit > self.settings.CompressedMaxByteCount {
		return nil, ErrProgramImportTree
	}
	clean := *target
	clean.RawQuery = ""
	clean.RawPath = ""
	if _, err := importSourceUrl(clean.String()); err != nil {
		return nil, ErrProgramImportTree
	}
	egress, err := self.member.SidecarEgress()
	if err != nil {
		return nil, err
	}
	settings := egress.Settings()
	ctx, cancel := context.WithTimeout(ctx, settings.FetchTimeout)
	defer cancel()
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return nil, err
	}
	defer session.Close()
	data, err := readProgramImportPublic(ctx, session, target, limit, int64(settings.FetchHeaderMaxByteCount))
	if err != nil {
		return nil, err
	}
	if err = self.reviewing(ctx); err != nil {
		return nil, err
	}
	return data, nil
}

// The session verifies every DNS answer and the whole set again on dial.
// A single HTTPS exchange, without decompression, accounts the compressed
// archive against the same limit the bounded tree reader will enforce.
func readProgramImportPublic(ctx context.Context, session FetchSession, target *url.URL, limit, headers int64) ([]byte, error) {
	if session == nil || target == nil || target.Scheme != "https" || !importPublicHost(target.Host, false) ||
		target.Host != target.Hostname() || target.User != nil || target.Fragment != "" || limit <= 0 || headers <= 0 {
		return nil, ErrProgramImportTree
	}
	host := target.Host
	addresses, err := session.Resolve(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, programImportReadError(err)
	}
	transport := programImportTransport(host, addresses, func(dialCtx context.Context, host string, addresses []netip.Addr) (net.Conn, error) {
		return session.DialPinned(dialCtx, host, 443, addresses)
	}, nil, headers)
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Close = true
	return programImportResponse(transport, request, limit)
}

// One HTTPS exchange with host at addresses, over the connection that dial makes. Nil roots are the system's.
func programImportTransport(host string, addresses []netip.Addr, dial func(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error), roots *x509.CertPool, headers int64) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != net.JoinHostPort(host, "443") {
				return nil, ErrProgramImportTree
			}
			return dial(ctx, host, addresses)
		},
		TLSClientConfig:   &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: headers,
	}
}

// Why a lookup or a dial of a source failed: the egress's own refusal where the exit it left by did not carry it, which
// is no word on the source, and else ErrProgramImportTree, a name or an address the egress refuses included.
func programImportReadError(err error) error {
	switch SidecarEgressCodeOf(err) {
	case "", SidecarEgressCodeAddressRefused, SidecarEgressCodePortRefused, SidecarEgressCodeNameRefused, SidecarEgressCodeNoSuchHost:
		return ErrProgramImportTree
	}
	return importUnreached(err)
}

// Responses, URLs and Git server messages never enter an error.
func programImportResponse(transport http.RoundTripper, request *http.Request, limit int64) ([]byte, error) {
	response, err := programImportExchange(transport, request, limit)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, cut, err := fetchReadAtMost(response.Body, limit)
	if err != nil || cut || len(data) == 0 || response.ContentLength >= 0 && response.ContentLength != int64(len(data)) {
		return nil, ErrProgramImportTree
	}
	return data, nil
}

// The answer to one request, its content still to be read, as it was sent and of no more than limit bytes where it says
// how many it has. Only a plain success is one: a redirect is refused.
func programImportExchange(transport http.RoundTripper, request *http.Request, limit int64) (_ *http.Response, err error) {
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, programImportReadError(err)
	}
	defer func() {
		if err != nil {
			response.Body.Close()
		}
	}()
	switch response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return nil, errProgramImportClosed
	}
	encoding := response.Header.Values("Content-Encoding")
	if response.StatusCode != http.StatusOK || response.ContentLength > limit || response.Uncompressed ||
		len(encoding) > 0 && (len(encoding) != 1 || !strings.EqualFold(encoding[0], "identity")) {
		return nil, ErrProgramImportTree
	}
	return response, nil
}

// Validate the source address before reading up to the requested byte limit.
func (self *programImportOwner) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	target, err := importSourceUrl(address)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	return self.readPublic(ctx, target, limit)
}

// Public repository pages have a known forge. A generic HTTPS .git URL
// may also have nested owners. Its archive stays on the same host.
func programImportRepositoryURL(repository string) (*url.URL, error) {
	source, err := parseImportSource(repository)
	if err != nil || source.kind != "git" || source.address != repository {
		return nil, ErrProgramImportTree
	}
	target, err := importSourceUrl(repository)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	target.Path = strings.TrimSuffix(strings.TrimSuffix(target.Path, "/"), ".git")
	if target.Path == "" || target.Path == "/" || strings.HasSuffix(target.Path, "/") || path.Base(target.Path) == "." || path.Base(target.Path) == ".." {
		return nil, ErrProgramImportTree
	}
	return target, nil
}

// Read the exact advertisement; a host's HEAD is authoritative. A branch
// and tag with the same spelling require an explicit unambiguous ref.
func (self *programImportOwner) ResolvePublicRef(ctx context.Context, repository, ref string) (string, error) {
	if err := self.reviewing(ctx); err != nil {
		return "", err
	}
	target, err := programImportRepositoryURL(repository)
	if err != nil || ref != "" && !importRef(ref) {
		return "", ErrProgramImportTree
	}
	target.Path += ".git/info/refs"
	target.RawQuery = "service=git-upload-pack"
	data, err := self.readPublic(ctx, target, self.settings.CompressedMaxByteCount)
	if errors.Is(err, errProgramImportClosed) {
		return "", ErrProgramImportPrivate
	}
	if err != nil {
		return "", err
	}
	return programImportAdvertised(data, ref)
}

// Accept only the length-framed upload-pack advertisement. No object
// negotiation or follow-up request can turn a ref into a different pin.
func programImportAdvertised(data []byte, ref string) (string, error) {
	if ref != "" && !importRef(ref) {
		return "", ErrProgramImportTree
	}
	next := func() ([]byte, bool) {
		if len(data) < 4 {
			return nil, false
		}
		size, err := strconv.ParseUint(string(data[:4]), 16, 16)
		if err != nil || size > uint64(len(data)) || size > 65520 || size != 0 && size <= 4 {
			return nil, false
		}
		if size == 0 {
			data = data[4:]
			return nil, true
		}
		body := data[4:size]
		data = data[size:]
		return bytes.TrimSuffix(body, []byte("\n")), true
	}
	if service, ok := next(); !ok || string(service) != "# service=git-upload-pack" {
		return "", ErrProgramImportTree
	}
	if flush, ok := next(); !ok || flush != nil {
		return "", ErrProgramImportTree
	}
	names := []string{"HEAD"}
	if ref != "" {
		names = []string{"refs/heads/" + ref, "refs/tags/" + ref}
		if strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/") {
			names = []string{ref}
		}
	}
	var selected, peeled, tag string
	for first := true; ; first = false {
		packet, ok := next()
		if !ok {
			return "", ErrProgramImportTree
		}
		if packet == nil {
			break
		}
		line, _, capabilities := strings.Cut(string(packet), "\x00")
		hash, name, found := strings.Cut(line, " ")
		if !found || name == "" || !importCommit(hash) || strings.Trim(hash, "0") == "" || !first && capabilities || strings.ContainsAny(name, " \t\r\n") {
			return "", ErrProgramImportTree
		}
		for _, wanted := range names {
			if name == wanted {
				if selected != "" {
					return "", ErrProgramImportTree
				}
				selected = hash
				if strings.HasPrefix(name, "refs/tags/") {
					tag = name
				}
			} else if name == wanted+"^{}" {
				if peeled != "" || wanted != tag {
					return "", ErrProgramImportTree
				}
				peeled = hash
			}
		}
	}
	if len(data) != 0 || selected == "" {
		return "", ErrProgramImportTree
	}
	if peeled != "" {
		return peeled, nil
	}
	return selected, nil
}

// The caller supplies an immutable pin only. In particular, a received
// pack never requests info/refs, follows a branch or uses a sender's host.
func programImportArchiveURL(repository, commit string) (*url.URL, string, error) {
	target, err := programImportRepositoryURL(repository)
	if err != nil || !importCommit(commit) || strings.Trim(commit, "0") == "" {
		return nil, "", ErrProgramImportTree
	}
	name := path.Base(target.Path)
	var root string
	switch target.Host {
	case "github.com":
		target.Host = "codeload.github.com"
		target.Path += "/tar.gz/" + commit
		root = name + "-" + commit
	case "gitlab.com":
		root = name + "-" + commit
		target.Path += "/-/archive/" + commit + "/" + root + ".tar.gz"
	case "bitbucket.org":
		root = path.Base(path.Dir(target.Path)) + "-" + name + "-" + commit[:12]
		target.Path += "/get/" + commit + ".tar.gz"
	default:
		root = name
		target.Path += "/archive/" + commit + ".tar.gz"
	}
	return target, root, nil
}

// Return the pinned archive with the expected tree root and download host.
func (self *programImportOwner) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	target, root, err := programImportArchiveURL(repository, commit)
	if err != nil {
		return nil, "", "", err
	}
	data, err := self.readPublic(ctx, target, limit)
	if err != nil {
		return nil, "", "", err
	}
	return data, root, target.Host, nil
}

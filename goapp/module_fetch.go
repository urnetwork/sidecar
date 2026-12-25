// A build's downloads by the way out that a web fetch takes (§22.4, Q-WASM-7): the app opens a session of the sidecar's
// egress, and every connection of the build goes through it.

package goapp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// The part of the root's FetchSession that a build needs. It checks every address it answers or dials.
type ModuleSession interface {
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error)
	Close() error
}

type SessionModuleFetcherArgs struct {
	// nil for the defaults
	Settings *BuildSettings
	// opens the session at the first download, so a build that needs none opens none
	Open func(ctx context.Context) (ModuleSession, error)
	// nil for the system's
	RootCAs *x509.CertPool
}

// A ModuleFetcher for one build. It sends no more than any Go client does, and follows redirects to https alone. Close
// ends its session. Safe for concurrent use.
type SessionModuleFetcher struct {
	settings *BuildSettings
	client   *http.Client
	open     func(ctx context.Context) (ModuleSession, error)
	// until Close. The transport's dials go on after the request they were for, which only this ends
	ctx    context.Context
	cancel context.CancelFunc

	stateLock sync.Mutex
	session   ModuleSession
}

func NewSessionModuleFetcher(args *SessionModuleFetcherArgs) *SessionModuleFetcher {
	settings := args.Settings
	if settings == nil {
		settings = DefaultBuildSettings()
	}
	ctx, cancel := context.WithCancel(context.Background())
	fetcher := &SessionModuleFetcher{settings: settings, open: args.Open, ctx: ctx, cancel: cancel}
	transport := &http.Transport{
		DialContext:         fetcher.dial,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxConnsPerHost:     settings.ModuleFetchMaxCount,
		MaxIdleConnsPerHost: settings.ModuleFetchMaxCount,
	}
	if args.RootCAs != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: args.RootCAs}
	}
	fetcher.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(request *http.Request, previous []*http.Request) error {
			if request.URL.Scheme != "https" {
				return errors.New("redirected away from https")
			}
			if settings.ModuleRedirectMaxCount < len(previous) {
				return errors.New("redirected too often")
			}
			return nil
		},
	}
	return fetcher
}

func (self *SessionModuleFetcher) dial(ctx context.Context, network string, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(self.ctx, cancel)()
	session, err := self.openSession(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := func() (net.Conn, error) {
		addrs, err := session.Resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		return session.DialPinned(ctx, host, uint16(port), addrs)
	}()
	if err != nil && ctx.Err() == nil {
		// an exit may have gone: the next download opens another session
		self.dropSession(session)
	}
	return conn, err
}

func (self *SessionModuleFetcher) dropSession(session ModuleSession) {
	dropped := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.session != session {
			return false
		}
		self.session = nil
		return true
	}()
	if dropped {
		session.Close()
	}
}

// The one session, opened by whoever dials first while the others wait.
func (self *SessionModuleFetcher) openSession(ctx context.Context) (ModuleSession, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if self.session == nil {
		session, err := self.open(ctx)
		if err != nil {
			return nil, err
		}
		self.session = session
	}
	return self.session, nil
}

func (self *SessionModuleFetcher) FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.ModuleFetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if request.URL.Scheme != "https" {
		return nil, fmt.Errorf("%s: modules come over https alone", url)
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return nil, fmt.Errorf("%s: %w", url, ErrModuleNotFound)
	default:
		return nil, fmt.Errorf("%s answered %s", url, response.Status)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maxByteCount+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < int64(len(content)) {
		return nil, fmt.Errorf("%s is over %d bytes", url, maxByteCount)
	}
	return content, nil
}

func (self *SessionModuleFetcher) Close() error {
	// first, since who opens the session holds the lock meanwhile
	self.cancel()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.client.CloseIdleConnections()
	if self.session == nil {
		return nil
	}
	session := self.session
	self.session = nil
	return session.Close()
}

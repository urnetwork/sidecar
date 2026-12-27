//go:build !ios_extension && !sidecar_http

// The names an enclave's overlay doesn't own (DESIGN-COMPUTE §11.8, §11.10): its daemon's resolver asks public DNS over
// HTTPS, on sockets of its own without the transport's mark, so the kernel sends them where it sends the agents' own
// traffic: through ur tun to auto's or exits' destination, out of the host interface under direct, and nowhere under
// none. The provider that carries them sees no name. A question and its answer go to no log.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// Where an enclave's other names are asked.
type EnclaveDnsUpstreamSettings struct {
	// DNS over HTTPS (RFC 8484) by address, so that no name is needed to reach one, asked in this order.
	Urls []string
	// How long one has before the next is asked too.
	UrlTimeout time.Duration
	// How many connections to one stay open between questions, and how long.
	IdleConnCount   int
	IdleConnTimeout time.Duration
}

// connect's own remote resolvers, two operators within the bridge resolver's 5 s for a question.
func DefaultEnclaveDnsUpstreamSettings() *EnclaveDnsUpstreamSettings {
	return &EnclaveDnsUpstreamSettings{
		Urls:       slices.Clone(connect.DefaultDnsResolverSettings().RemoteDohUrlsIpv4),
		UrlTimeout: 1500 * time.Millisecond, IdleConnCount: 2, IdleConnTimeout: time.Minute,
	}
}

var ErrEnclaveDnsUpstream = errors.New("no public resolver answers under the enclave's egress")

// The upstream, closed until SetOn. Safe for concurrent use.
type EnclaveDnsUpstream struct {
	settings *EnclaveDnsUpstreamSettings
	// a mode's own connections, a test's trusting its own server
	newTransport func() *http.Transport

	stateLock sync.Mutex
	// the connections of the mode in force, nil while it has no internet
	transport *http.Transport
}

func NewEnclaveDnsUpstream(settings *EnclaveDnsUpstreamSettings) *EnclaveDnsUpstream {
	if settings == nil {
		settings = DefaultEnclaveDnsUpstreamSettings()
	}
	self := &EnclaveDnsUpstream{settings: settings}
	self.newTransport = func() *http.Transport {
		return &http.Transport{
			DialContext:       (&net.Dialer{Timeout: settings.UrlTimeout}).DialContext,
			ForceAttemptHTTP2: true, TLSHandshakeTimeout: settings.UrlTimeout,
			MaxIdleConnsPerHost: settings.IdleConnCount, IdleConnTimeout: settings.IdleConnTimeout,
		}
	}
	return self
}

// Asks on new connections from here on, or refuses every question. Called at each change of the egress mode, since a
// connection of the mode before leads nowhere.
func (self *EnclaveDnsUpstream) SetOn(on bool) {
	var next *http.Transport
	if on {
		next = self.newTransport()
	}
	self.swap(nil, next)
}

// Puts next in place of what is in force; with an expected one, only in place of that.
func (self *EnclaveDnsUpstream) swap(expected *http.Transport, next *http.Transport) {
	self.stateLock.Lock()
	previous := self.transport
	if expected == nil || expected == previous {
		self.transport = next
	}
	self.stateLock.Unlock()
	if previous != nil && (expected == nil || expected == previous) {
		previous.CloseIdleConnections()
	}
}

// Answers a question in DNS's wire form with the first answer of a resolver, its id the question's.
func (self *EnclaveDnsUpstream) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	self.stateLock.Lock()
	transport := self.transport
	self.stateLock.Unlock()
	if transport == nil || len(query) < enclaveDnsHeaderByteCount || len(self.settings.Urls) == 0 {
		return nil, ErrEnclaveDnsUpstream
	}
	// RFC 8484 4.1's id of 0
	asked := slices.Clone(query)
	asked[0], asked[1] = 0, 0
	// the others end with the first answer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		answer []byte
		err    error
	}
	results := make(chan result, len(self.settings.Urls))
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	next, waiting := 0, 0
	var failure error
	for next < len(self.settings.Urls) || 0 < waiting {
		var later <-chan time.Time
		if next < len(self.settings.Urls) {
			url := self.settings.Urls[next]
			next, waiting = next+1, waiting+1
			go func() {
				answer, err := enclaveDnsAsk(ctx, client, url, asked)
				results <- result{answer, err}
			}()
			if next < len(self.settings.Urls) {
				later = time.After(self.settings.UrlTimeout)
			}
		}
		select {
		case <-ctx.Done():
			// nobody answered in time: the next question takes connections of its own
			self.swap(transport, self.newTransport())
			return nil, fmt.Errorf("%w: %w", ErrEnclaveDnsUpstream, ctx.Err())
		case <-later:
		case given := <-results:
			waiting -= 1
			if given.err == nil {
				copy(given.answer, query[:2])
				return given.answer, nil
			}
			failure = given.err
		}
	}
	self.swap(transport, self.newTransport())
	return nil, fmt.Errorf("%w: %w", ErrEnclaveDnsUpstream, failure)
}

func enclaveDnsAsk(ctx context.Context, client *http.Client, url string, query []byte) ([]byte, error) {
	const mediaType, answerMaxByteCount = "application/dns-message", 65535
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", mediaType)
	request.Header.Set("Accept", mediaType)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, answerMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != mediaType || answerMaxByteCount < len(answer) ||
		len(answer) < enclaveDnsHeaderByteCount || answer[2]&0x80 == 0 {
		return nil, fmt.Errorf("status %d is no answer", response.StatusCode)
	}
	return answer, nil
}

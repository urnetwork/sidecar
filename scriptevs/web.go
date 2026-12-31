package scriptevs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
	"github.com/urnetwork/sidecar/urbash"
)

// Sends curl's requests by the way out that a script has: the daemon's in a terminal, its run's in the Harness. What isn't
// let through is told in curl's words and statuses, with what works instead.
type WebSender struct {
	Exchange func(ctx context.Context, request *sidecar.WebRequest) (*sidecar.WebAnswer, error)
	// Answers whether the caller may connect to a host of this computer or its network by itself, a *sidecar.FetchError
	// for why not. Nil where nobody may. LookUp finds a name of that network, nil for this computer's resolver.
	MayDial func(ctx context.Context, host string) error
	LookUp  func(ctx context.Context, host string) ([]netip.Addr, error)
	// Whether a body is read whole before it goes, for a way that shows it to somebody. The most bytes that it may have.
	HoldsBody         bool
	BodyMostByteCount int64
	// Nil for the computer's.
	Now func() time.Time
}

func (self *WebSender) Send(ctx context.Context, request *curl.Request) (*curl.Reply, error) {
	now := self.Now
	if now == nil {
		now = time.Now
	}
	start := now()
	isLocal := self.MayDial != nil && sidecar.WebIsLocalHost(request.Host)
	if request.IsInsecure && !isLocal {
		return nil, &curl.Failure{Status: curl.StatusDenied, Text: self.insecureText(request)}
	}
	if isLocal {
		if request.IsRedirect && !sidecar.WebIsLocalHost(request.RedirectHost) {
			return nil, &curl.Failure{Status: curl.StatusDenied, Text: fmt.Sprintf("%s sends this on to %s, which is this computer or its network. If you mean it, ask for that address itself", request.RedirectHost, request.Host)}
		}
		if err := self.MayDial(ctx, request.Host); err != nil {
			return nil, self.failure(request, now().Sub(start), err)
		}
		return (&curl.DialSender{Resolve: self.resolveLocal, TakesInsecure: true}).Send(ctx, request)
	}
	sent := &sidecar.WebRequest{Method: request.Method, IsSecure: request.IsSecure, Host: request.Host, Port: request.Port, Target: request.Target, Version: request.Version,
		Headers: request.Headers, BodyByteCount: request.BodyByteCount, IsRedirect: request.IsRedirect, TlsVersion: request.TlsVersion, TlsMostVersion: request.TlsMostVersion}
	endBody := func() {}
	if request.Body != nil && self.HoldsBody {
		if err := self.hold(request, sent); err != nil {
			return nil, err
		}
	} else if request.Body != nil {
		sent.Body, endBody = framedBody(request)
	}
	answer, err := self.Exchange(ctx, sent)
	if err != nil {
		endBody()
		return nil, self.failure(request, now().Sub(start), err)
	}
	at := func(after time.Duration) time.Time {
		if after == 0 {
			return time.Time{}
		}
		return start.Add(after)
	}
	return &curl.Reply{Stream: &sentStream{ReadCloser: answer.Stream, endBody: endBody}, Remote: answer.Remote, Resolved: at(answer.ResolvedAfter), Connected: at(answer.ConnectedAfter), Secured: at(answer.SecuredAfter)}, nil
}

// Why -k isn't taken: only a person's own computer and network answer with a certificate that nobody else could check.
func (self *WebSender) insecureText(request *curl.Request) string {
	if self.MayDial == nil {
		return curl.InsecureText
	}
	return request.Host + " isn't this computer or its network, and only there does -k leave certificates unchecked. Leave it out"
}

func (self *WebSender) resolveLocal(ctx context.Context, host string) ([]netip.Addr, error) {
	lookUp := self.LookUp
	if lookUp == nil {
		lookUp = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addresses, err := sidecar.WebLocalAddresses(ctx, host, lookUp)
	if refusal := (*sidecar.FetchError)(nil); errors.As(err, &refusal) {
		return nil, &curl.Failure{Status: curl.StatusDenied, Text: refusal.Message}
	}
	return addresses, err
}

// A request's body as it goes on the wire, and what ends its reading.
func framedBody(request *curl.Request) (io.Reader, func()) {
	framed, writer := io.Pipe()
	go func() { writer.CloseWithError(request.WriteBody(writer)) }()
	return framed, func() { framed.Close() }
}

// An answer whose end is that of what was still being sent too.
type sentStream struct {
	io.ReadCloser
	endBody func()
}

// Says in curl's words why the way out ended an answer, and leaves what the connection itself says.
func (self *sentStream) Read(buffer []byte) (int, error) {
	count, err := self.ReadCloser.Read(buffer)
	if refusal := (*sidecar.FetchError)(nil); errors.As(err, &refusal) {
		status := map[string]curl.Status{sidecar.FetchCodeTooLarge: curl.StatusFileSize, sidecar.FetchCodeTimeout: curl.StatusTimeout}[refusal.Code]
		if status == 0 {
			status = curl.StatusReceive
		}
		return count, &curl.Failure{Status: status, Text: refusal.Message}
	}
	return count, err
}

func (self *sentStream) Close() error {
	err := self.ReadCloser.Close()
	self.endBody()
	return err
}

// Reads the body whole, and says its size where it would have come in chunks.
func (self *WebSender) hold(request *curl.Request, sent *sidecar.WebRequest) error {
	content, err := io.ReadAll(io.LimitReader(request.Body, self.BodyMostByteCount+1))
	if err != nil {
		return err
	}
	if self.BodyMostByteCount < int64(len(content)) {
		return &curl.Failure{Status: curl.StatusUpload, Text: fmt.Sprintf("more than %d MB, which is the most that you can send in one request. Send it in parts", self.BodyMostByteCount/(1024*1024))}
	}
	if request.BodyByteCount < 0 {
		sent.Headers = []string{}
		for _, line := range request.Headers {
			if name, _, _ := strings.Cut(line, ":"); strings.EqualFold(name, "Transfer-Encoding") {
				line = fmt.Sprintf("Content-Length: %d", len(content))
			}
			sent.Headers = append(sent.Headers, line)
		}
	}
	sent.BodyByteCount, sent.Body = int64(len(content)), bytes.NewReader(content)
	return nil
}

func (self *WebSender) failure(request *curl.Request, took time.Duration, err error) error {
	if failure := (*curl.Failure)(nil); errors.As(err, &failure) {
		return failure
	}
	said := err.Error()
	if refusal := (*sidecar.FetchError)(nil); errors.As(err, &refusal) {
		said = refusal.Message
	}
	fail := func(status curl.Status, format string, args ...any) error {
		return &curl.Failure{Status: status, Text: fmt.Sprintf(format, args...)}
	}
	connect := fmt.Sprintf("Failed to connect to %s port %d after %d ms: Could not connect to server", request.Host, request.Port, took.Milliseconds())
	switch code := sidecar.FetchCodeOf(err); code {
	case string(sidecar.SidecarEgressCodeNoSuchHost):
		return fail(curl.StatusNoHost, "Could not resolve host: %s", request.Host)
	case sidecar.FetchCodeCertificate:
		return fail(curl.StatusCertificate, "%s", said)
	case sidecar.FetchCodeTls:
		return fail(curl.StatusTls, "%s", said)
	case sidecar.FetchCodeTimeout:
		return fail(curl.StatusTimeout, "%s", connect)
	case sidecar.FetchCodeUnreachable:
		// through an exit nobody can say whether it was refused
		return &curl.Failure{Status: curl.StatusNoConnection, Text: connect, IsRefused: true}
	case string(sidecar.SidecarEgressCodeAddressRefused):
		return fail(curl.StatusDenied, "%s leads to this computer or a private network, and curl here opens public addresses alone. Your network's own programs are at https://<name>.<network>.ur.network", request.Host)
	case string(sidecar.SidecarEgressCodeNameRefused):
		return fail(curl.StatusDenied, "%s is a name inside your network, which curl here doesn't open. Its programs are at https://<name>.<network>.ur.network", request.Host)
	case string(sidecar.SidecarEgressCodePortRefused):
		return fail(curl.StatusDenied, "port %d isn't open to curl here. 80, 443 and most of those from 1024 on are", request.Port)
	case sidecar.FetchCodeUrlRefused:
		return fail(curl.StatusBadAddress, "%s", said)
	case sidecar.FetchCodeRobotsDisallowed:
		return fail(curl.StatusDenied, "%s asks programs not to read this page (robots.txt). Look for another source with `web-search`", request.Host)
	case sidecar.FetchCodeRobotsUnavailable:
		return fail(curl.StatusDenied, "the robots.txt of %s can't be read now, so nobody can tell whether this page may be. Try again in a few minutes", request.Host)
	case sidecar.FetchCodeRateLimited, string(sidecar.SidecarEgressCodeBusy):
		if refusal := (*sidecar.FetchError)(nil); errors.As(err, &refusal) && 0 < refusal.RetryAfter {
			return fail(curl.StatusDenied, "too many requests at once. Try again in %s, or put sleep between them", refusal.RetryAfter.Round(time.Second/10))
		} else if self.HoldsBody && refusal != nil {
			// a run's own count, which no waiting gives back
			return fail(curl.StatusDenied, "%s", said)
		}
		return fail(curl.StatusDenied, "too many requests at once. Put sleep between them")
	case sidecar.FetchCodeOff:
		return fail(curl.StatusDenied, "%s", said)
	case sidecar.FetchCodeDenied:
		return fail(curl.StatusDenied, "%s", said)
	case "":
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fail(curl.StatusTimeout, "%s", connect)
		}
		return fail(curl.StatusNoConnection, "%s", said)
	default:
		return fail(curl.StatusNoConnection, "no way out to the internet from this device now (%s). `status` says how it stands", code)
	}
}

// curl for an agent's script: its run decides about each request, and one that waits for the person ends the script.
func scriptCurl(script *sidecar.HarnessScript, address func(ctx context.Context, address string) (string, error), end context.CancelCauseFunc) bash.Command {
	if script.Web == nil {
		return urbash.CurlCommand(&urbash.CurlArgs{Sender: noWeb{}, Address: address})
	}
	settings := curl.DefaultSettings()
	settings.RedirectCount, settings.RedirectMostCount = min(settings.RedirectCount, script.WebRedirectCount), script.WebRedirectCount
	sender := &WebSender{HoldsBody: true, BodyMostByteCount: script.WebSendByteCount, Now: script.Now, Exchange: func(ctx context.Context, request *sidecar.WebRequest) (*sidecar.WebAnswer, error) {
		answer, err := script.Web(ctx, request)
		if sidecar.HarnessScriptEnds(err) {
			end(err)
			return nil, &curl.Failure{Status: curl.StatusDenied, Text: "this request waits for your person's yes"}
		}
		return answer, err
	}}
	return urbash.CurlCommand(&urbash.CurlArgs{Sender: sender, UserAgent: script.WebAgent, Settings: settings, Address: address})
}

// The way of an agent that has none to the web.
type noWeb struct{}

func (noWeb) Send(context.Context, *curl.Request) (*curl.Reply, error) {
	return nil, &curl.Failure{Status: curl.StatusDenied, Text: "you have no way to the web in this session, with fetch neither. Go on with what is under /evs, and say what you would need from there"}
}

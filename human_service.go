//go:build !ios_extension && !sidecar_http

// Service requests keep the judged stand-in through admission, action
// signing and recording. The daemon fills a private buffer at the last
// HTTPS boundary, for exactly the connection and host on the card.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// One pass over the daemon's canonical JSON. An inserted value cannot
// introduce a second stand-in, a field name or a new JSON member.
func humanServiceBody(body string, values *humanValues) ([]byte, []HumanInputField, error) {
	var fields []HumanInputField
	filled, err := humanJson([]byte(body), false, func(text string) (string, error) {
		found, err := humanStandIns(text)
		if err != nil || len(found) == 0 {
			return text, err
		}
		var out strings.Builder
		start := 0
		for _, stand := range found {
			if !slices.Contains(fields, stand.field) {
				fields = append(fields, stand.field)
			}
			if values != nil {
				value, ok := values.byField[stand.field]
				if !ok {
					return "", ErrHumanInputUnavailable
				}
				out.WriteString(text[start:stand.start])
				out.Write(value)
				start = stand.end
			}
		}
		out.WriteString(text[start:])
		return out.String(), nil
	})
	return filled, fields, err
}

// The service allowlist was checked by judge and again by the egress.
// A value has no alternate host, port, scheme, redirect or retry.
func (self *ServiceComponent) humanBody(ctx context.Context, call *ServiceCall, target *url.URL, arguments *serviceCallArguments) ([]byte, *humanValues, error) {
	if arguments == nil || arguments.human && arguments.env == nil {
		return nil, nil, ErrHumanInputUnavailable
	}
	env := arguments.env
	if env == nil {
		return nil, nil, nil
	}
	harnessCall, _ := HarnessCallFromContext(ctx)
	if !arguments.human {
		echoes := arguments.input.echoesForRun(env.RunId)
		harnessCall.givenPrivate(echoes)
		arguments.given = echoes
		return nil, echoes, nil
	}
	if arguments.input == nil || target.Scheme != "https" || target.Hostname() != call.Host || target.User != nil || target.Port() != "" && target.Port() != "443" || !call.HasBody {
		return nil, nil, ErrHumanInputUnavailable
	}
	_, fields, err := humanServiceBody(call.Body, nil)
	if err != nil || len(fields) == 0 {
		return nil, nil, ErrHumanInputField
	}
	destination := humanServiceDestination(call.Host, call.RepoId)
	request := HumanInputRequest{RunId: env.RunId, AgentId: env.AgentId, Tool: "service_call", Tainted: env.CountsTainted || env.Tainted(), Destination: destination, Resembles: self.humanLookalike(call.Host), Call: call.Method + " " + target.String() + "\n" + call.Body}
	values, err := arguments.input.resolve(ctx, request, fields)
	if err != nil {
		if parked := (*harnessParkedError)(nil); errors.As(err, &parked) {
			// the call waits for the person and nothing left: its rates count it when it is made with their answer
			self.rates.giveBack(arguments.taken)
			arguments.taken = nil
		}
		return nil, nil, err
	}
	defer values.close()
	harnessCall.givenPrivate(values)
	arguments.given = &humanValues{echoes: values.echoes}
	if !request.Tainted && env.Tainted() {
		return nil, nil, ErrHumanInputDeclined
	}
	filled, _, err := humanServiceBody(call.Body, values)
	if err != nil || len(filled) > self.settings.RequestBodyMaxByteCount || request.Tainted && len(filled) > self.settings.TaintedRequestBodyMaxByteCount {
		clear(filled)
		return nil, nil, ErrHumanInputField
	}
	return filled, values, nil
}

// Remove echoes before the ordinary service mask, write-effect result,
// cache, record and model. A malformed redirect is never an input sink.
func (self *serviceAnswer) maskHuman(values *humanValues) {
	if values == nil {
		return
	}
	for key, items := range self.header {
		if !bytes.Equal(values.mask([]byte(key)), []byte(key)) {
			delete(self.header, key)
			continue
		}
		for i, item := range items {
			items[i] = string(values.mask([]byte(item)))
		}
	}
	if self.redirectHost != "" {
		self.redirectHost = ""
	}
	if len(self.body) > 0 {
		clean := values.maskBody(self.body)
		if !bytes.Equal(clean, self.body) {
			clear(self.body)
			self.body = clean
		}
	}
}

// Letters a reader takes for others, each read as one of them.
var humanLookalikeLetters = strings.NewReplacer("rn", "m", "vv", "w", "cl", "d", "0", "o", "1", "l", "i", "l", "5", "s", "-", "")

// The domain of a service ur lists that host can be taken for, empty for none: host is under no listed service's domain,
// and its own reads the same once its letters are, or it holds the listed one before its real end. A service the person
// connected by a definition of their own can have such a host, and so can an instance they named.
func (self *ServiceComponent) humanLookalike(host string) string {
	if self.definitions == nil {
		return ""
	}
	source, err := self.definitions()
	if err != nil || source == nil {
		return ""
	}
	listed, err := source.ServiceDefinitions()
	if err != nil {
		return ""
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(dnsAsciiLower(host))
	if err != nil {
		return ""
	}
	resembles := ""
	for _, definition := range listed.List() {
		for _, known := range definition.Hosts {
			real, err := publicsuffix.EffectiveTLDPlusOne(dnsAsciiLower(known))
			switch {
			case err != nil:
			case real == domain:
				return ""
			case resembles == "" && (humanLookalikeLetters.Replace(real) == humanLookalikeLetters.Replace(domain) ||
				strings.Contains("."+dnsAsciiLower(host), "."+real+".")):
				resembles = real
			}
		}
	}
	return resembles
}

// Construct an identical binding and warning for the send and for a
// person choosing a saved input's origin from an existing connection.
func humanServiceDestination(host string, connectionId Id) HumanDestination {
	destination := HumanDestination{Origin: "https://" + net.JoinHostPort(host, "443"), ConnectionId: connectionId}
	if net.ParseIP(host) != nil || strings.Contains(host, "xn--") {
		destination.Warning = "Check this numeric or internationalized host carefully."
	}
	return destination
}

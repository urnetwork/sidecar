//go:build !ios_extension && !sidecar_http

// A plan's HTTPS requests share one automatic provider per login (§30.8).
// Discovery starts the pin before a first sign-in creates the login. Another
// device reads it with the login. A losing writer sends nothing.
//
// The login holds the person's choice as they made it, one for all their
// devices. Each device reads it for its own leg (ModelEgress.onLeg): a page
// takes auto for device and writes nothing over it but the provider it keeps,
// which a device that leaves by itself ignores.
package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
)

// A plan's signed origins and the provider the person picked for its traffic.
type planModelTransport struct {
	store  *PlanStore
	dialer *ModelEgressDialer
	planId string
	// The way out from this device, the person's choice as this leg takes it.
	choice ModelEgress
	page   bool
	// The policy's when this was made. Another ends it, and a newer policy that kept it doesn't.
	definition *PlanDefinition
	stateLock  sync.Mutex
	repoId     Id
	pin        *ServiceExit
}

// A copy for a first sign-in to save with the login it creates.
func (self *planModelTransport) PlanExit() *ServiceExit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pin.clone()
}

// A revocation takes the exit of the record being deleted, including when
// another login has since been connected.
func (self *planModelTransport) UsePlanExit(exit *ServiceExit) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoId = Id{}
	self.pin = exit.clone()
}

// A caller may not change a plan's egress merely by asking the client for it. choice is the person's, or the way it
// takes from this device.
func (self *Sidecar) modelPlanHttpClient(ctx context.Context, planId string, choice ModelEgress) (*http.Client, error) {
	store, err := self.PlanStore()
	if err != nil {
		return nil, err
	}
	return newModelPlanClient(ctx, store, self.ModelEgressDialer(), planId, choice, self.modelEgressPage())
}

// The client's one plan. Read the policy and route again for each request.
// The login holds the person's choice, the same on every device: a page's
// own way out is never written there, or it and their other devices would
// change the login under each other and drop the exit it keeps.
func newModelPlanClient(ctx context.Context, store *PlanStore, dialer *ModelEgressDialer, planId string, choice ModelEgress, page bool) (*http.Client, error) {
	choice = choice.onLeg(page)
	definition, _, err := store.Definition(planId)
	if err != nil {
		return nil, err
	}
	transport := &planModelTransport{store: store, dialer: dialer, planId: planId, choice: choice, page: page, definition: definition}
	entry, err := store.Get(ctx, planId)
	if err == nil {
		if entry.Connection.Plan.Egress.onLeg(page) != choice {
			return nil, &ModelEgressUnavailable{Choice: choice}
		}
		transport.repoId = entry.RepoId
		transport.pin = entry.Connection.Exit.clone()
	} else if !errors.Is(err, ErrPlanNotConnected) {
		return nil, err
	}
	return &http.Client{Transport: transport, CheckRedirect: func(request *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// Keep the first provider before the first lookup. A different pin seen at
// commit time closes this window. Another attempt may read the winning exit.
func (self *planModelTransport) open(ctx context.Context) (ServiceEgressDialSession, error) {
	repoId, held := func() (Id, *ServiceExit) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.repoId, self.pin.clone()
	}()
	window, err := self.dialer.open(ctx, &modelEgressRequest{provider: self.planId, choice: self.choice, plan: true, pin: held})
	if err != nil {
		return nil, err
	}
	kind, _, _ := self.choice.parts()
	if kind != "auto" || held != nil {
		return window, nil
	}
	id, country := window.Exit()
	pin := &ServiceExit{ClientId: id, Country: country, ChosenMs: self.dialer.clock.Now().UnixMilli()}
	if repoId != (Id{}) {
		entry, err := self.store.Update(ctx, repoId, func(connection *Connection) (*Connection, error) {
			if connection.Plan.Egress.onLeg(self.page) != self.choice || connection.State == ConnectionStateRemoved {
				return nil, ErrServiceEgressUnavailable
			}
			if connection.Exit != nil {
				return nil, nil
			}
			connection.Exit = pin.clone()
			return connection, nil
		})
		if err != nil {
			window.Close()
			return nil, err
		}
		pin = entry.Connection.Exit.clone()
		if pin == nil || pin.ClientId != id {
			window.Close()
			return nil, &ModelEgressUnavailable{Choice: self.choice}
		}
	}
	current := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.repoId != repoId || self.pin != nil && self.pin.ClientId != id {
			return false
		}
		self.pin = pin
		return true
	}()
	if !current {
		window.Close()
		return nil, &ModelEgressUnavailable{Choice: self.choice}
	}
	return window, nil
}

// A response owns its window until its reader closes.
type planEgressBody struct {
	io.ReadCloser
	window ServiceEgressDialSession
}

// Releases the response and its window even on a short read.
func (self *planEgressBody) Close() error {
	err := self.ReadCloser.Close()
	self.window.Close()
	return err
}

// The policy's host only, by the selected route's own resolver and a checked
// address. No proxy, cookies, redirects, idle connections or transport retries.
func (self *planModelTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	closeRequest := func() {
		if request.Body != nil {
			request.Body.Close()
		}
	}
	definition, _, err := self.store.Definition(self.planId)
	if err != nil || !definition.equal(self.definition) || !definition.AllowsUrl(request.URL.String()) || (request.Host != "" && request.Host != request.URL.Host) || request.Header.Get("Cookie") != "" {
		closeRequest()
		return nil, planRefusal(PlanCodeOff, self.planId, err, "the policy does not permit this request")
	}
	ctx := request.Context()
	var roots *x509.CertPool
	if self.dialer.roots != nil {
		if roots, err = self.dialer.roots(); err != nil {
			closeRequest()
			return nil, planRefusal(PlanCodeUnreachable, self.planId, err, "the plan's exit is not available")
		}
	}
	// the first use of an exit writes it to the login, a request of its own (http_request_trace.go)
	openCtx := withoutClientTrace(ctx)
	window, err := self.open(openCtx)
	if err != nil {
		closeRequest()
		return nil, planRefusal(PlanCodeUnreachable, self.planId, err, "the plan's exit is not available")
	}
	host := request.URL.Hostname()
	addrs, err := window.Resolve(openCtx, host)
	if err != nil {
		closeRequest()
		window.Close()
		return nil, planRefusal(PlanCodeUnreachable, self.planId, err, "the exit could not resolve the company's address")
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			latest, _, err := self.store.Definition(self.planId)
			if err != nil || !latest.equal(self.definition) || !latest.AllowsUrl(request.URL.String()) || address != net.JoinHostPort(host, "443") {
				return nil, planRefusal(PlanCodeOff, self.planId, err, "the plan changed while opening the exit")
			}
			return window.DialPinned(withoutClientTrace(ctx), host, serviceEgressHttpsPort, addrs)
		},
	}
	var reached atomic.Bool
	out := request.Clone(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		// from here a byte of the request may be on the wire
		GotConn: func(httptrace.GotConnInfo) { reached.Store(true) },
	}))
	if definition.SignIn.Referrer != "" {
		out.Header.Set("Referer", definition.SignIn.Referrer)
	}
	response, err := transport.RoundTrip(out)
	if err != nil {
		window.Close()
		var refused *PlanRefusal
		if !reached.Load() && !errors.As(err, &refused) {
			// nothing was sent, so a renewal token it held is unspent (plan_renew.go)
			return nil, planRefusal(PlanCodeUnreachable, self.planId, err, "no connection reached the company")
		}
		return nil, err
	}
	response.Body = &planEgressBody{ReadCloser: response.Body, window: window}
	return response, nil
}

// The person's choice, as their login keeps it, which stays device in a page.
// A newly synced selection also applies to a login with an unexpired shared
// token. An unreadable key never falls back to the previous route.
func (self *Sidecar) modelPlanChoice(ctx context.Context, planId string) (ModelEgress, error) {
	read, err := self.ModelsKey(ctx)
	if err != nil {
		return "", err
	}
	if read == nil || read.Unreadable {
		return "", ErrServiceEgressUnavailable
	}
	return read.Key.modelEgressOnLeg(planId, true, false), nil
}

// The provider remains pinned for the life of a selection. Changing it is
// conditional on the old selection still standing. The caller rereads the
// login and the member's choice after every write or lost race.
func (self *PlanStore) changeModelExit(ctx context.Context, entry *ConnectionEntry, choice ModelEgress) error {
	if !choice.valid() {
		return ErrServiceEgressUnavailable
	}
	_, err := self.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.Plan.Egress != entry.Connection.Plan.Egress || connection.State == ConnectionStateRemoved {
			return nil, nil
		}
		// Preserve a pending renewal and its note. Its presenter will check
		// the current selection again before opening any window.
		connection.Plan.Egress = choice
		connection.Exit = nil
		return connection, nil
	})
	return err
}

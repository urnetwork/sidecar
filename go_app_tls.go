//go:build !ios_extension && !sidecar_http

// A Go app's names at the TLS edge and their visitors (DESIGN-COMPUTE.md §58.5, §58.7; WASM-1, WASM-7, WASM-9,
// WASM-18). TLS ends in this app, with the network's key, which the program never sees; what it accepts carries plain
// HTTP/1.1. A name is one stream of the pipe, and each of its visitors a stream under it.
//
// A listen asks twice, for two things: the person says who may open the name and for how long, and this device's own
// publish then passes the approval gate as any publish does (tls_publish_listen.go), with the run it is for. The yes
// belongs to this file on this device. Where an audience beyond the network is meant, the run is tainted before the
// name opens, so nothing a visitor sends arrives in a run that isn't.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// A name that a run has open.
type goAppOpenName struct {
	name string
	// of a name at the TLS edge: how it is published
	published *TlsPublishResult
	// how many visitors it had
	visitorCount atomic.Int64
}

// A published name: *tlsPublishedListener, or a test's.
type goAppListener interface {
	AcceptContext(ctx context.Context) (net.Conn, error)
	Close() error
}

// Keeps a name among those the run has open, until the answered function is called. It refuses one that opened only once
// the run was over, as where the person took its permission back meanwhile.
func (self *goAppRun) openName(name *goAppOpenName) (func(), error) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil {
			return errGoAppEnded
		}
		self.openNames[name] = true
		self.lastActive = self.clock.Now()
		return nil
	}()
	if err != nil {
		return nil, err
	}
	self.changed()
	return func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.openNames, name)
		}()
		self.changed()
	}, nil
}

// Hands each visitor of a name to the file, as a stream under the name's own, until the file closes the name or nobody
// can come any more. Past StreamMaxCount at one time the next one waits at the door.
func (self *goAppRun) serveVisitors(ctx context.Context, request *goAppRequest, name *goAppOpenName, accept func(ctx context.Context) (net.Conn, error)) error {
	for {
		select {
		case self.visitorSlots <- struct{}{}:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		leave := func() { <-self.visitorSlots }
		conn, err := accept(ctx)
		if err != nil {
			leave()
			return newGoAppError(GoAppCodeClosed, "the name isn't open any more", err)
		}
		visitor, err := request.pipe.OpenUnder(request.stream)
		if err != nil || !self.begin() {
			conn.Close()
			leave()
			if errors.Is(err, wire.ErrTooManyStreams) {
				continue
			}
			return newGoAppError(GoAppCodeClosed, "the Go app closed the name", err)
		}
		name.visitorCount.Add(1)
		self.active()
		go func() {
			defer self.calls.Done()
			defer leave()
			head := &wire.VisitorHead{}
			if address := conn.RemoteAddr(); address != nil {
				head.RemoteAddress = address.String()
			}
			if err := wire.WriteMessage(visitor, head, nil); err != nil {
				conn.Close()
				visitor.Close()
				return
			}
			joinGoAppStream(self.ctx, self.clock, visitor, conn)
		}()
	}
}

// Notes the grant that a name of permission's runs under, in the run and in the vault. A permission that was taken back
// while the name was being published takes the grant with it.
func (self *goAppRun) noteGrant(ctx context.Context, permission *GoAppPermission, grantId []byte) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// a copy, since a call may be reading the permission that covers it
		grants := self.grants.clone()
		if held := grants.permission(permission.Key); held != nil && held.AtMillis == permission.AtMillis {
			held.GrantId = grantId
			self.grants = grants
		}
	}()
	if stands, err := self.network.noteGrant(self.sha256, permission, grantId); err != nil {
		self.log.note("the app couldn't note the grant of " + permission.Name + ": it ends by itself")
	} else if !stands {
		if err := self.network.endGrant(context.WithoutCancel(ctx), grantId); err != nil {
			self.log.note("the app couldn't end the grant of " + permission.Name + " yet: it ends by itself")
		}
	}
}

// ur.tls listen.
func goAppTlsListenCall(ctx context.Context, run *goAppRun, request *goAppRequest) error {
	args := &wire.ListenRequest{}
	if err := request.read(args); err != nil {
		return err
	}
	name, namespace, err := ParseSocketName(args.Address)
	if err != nil || namespace != SocketNamespaceTls {
		return newGoAppError(GoAppCodeInvalid, "a name is tls/<port>/<host>, on port 443, 8443, 8883 or 5671", err)
	}
	if args.Audience == "" {
		args.Audience = TlsPublishAudienceMembers
	}
	if _, ok := tlsPublishAudienceOf(args.Audience); !ok || args.DurationMillis < 0 {
		return newGoAppError(GoAppCodeInvalid, "an audience is members, members-device, accounts, invited, link or public", nil)
	}
	if !run.network.canListen() {
		run.stateLock.Lock()
		run.publishDenied = true
		run.stateLock.Unlock()
		run.changed()
		failed := newGoAppError(GoAppCodeCannotListen, "a page in a browser can't publish", nil)
		failed.Devices = run.network.listenDevices()
		return failed
	}
	deviceId := run.deviceId
	need := &goAppNeed{area: goAppAreaTls, thing: name, name: name, deviceId: &deviceId, audience: args.Audience,
		duration: time.Duration(args.DurationMillis) * time.Millisecond}
	if need.host, need.audiences, need.longest, err = run.network.publishChoices(ctx, name); err != nil {
		run.recordAct(request.name(), need.name, GoAppActRefused, "")
		return goAppTlsError(err)
	}
	permission, err := run.need(ctx, request, need)
	if err != nil {
		run.recordAct(request.name(), need.name, goAppOutcomeOf(err), "")
		return err
	}
	settings := &TlsPublishSettings{Audience: args.Audience, Expires: need.duration, Summary: goAppPublishSummary(run.name, run.sha256)}
	if permission != nil {
		// what the person chose, not what the program proposed: its end is fixed, so asking the gate again asks the same
		settings.Audience, settings.Expires = permission.Audience, 0
		if permission.ExpiresMillis != 0 {
			settings.ExpiresAt = time.UnixMilli(permission.ExpiresMillis)
		}
	} else if settings.Expires != 0 {
		settings.Expires, settings.ExpiresAt = 0, run.clock.Now().Add(settings.Expires)
	}
	_, portAndHost, _ := strings.Cut(name, "/")
	port, host, _ := strings.Cut(portAndHost, "/")
	settings.Host = host
	settings.Port, _ = strconv.Atoi(port)
	runId, agentId := run.harness.Id(), run.harness.AgentId()
	settings.RunId, settings.AgentId = &runId, &agentId
	if permission != nil && permission.Started && permission.DeviceId != nil && *permission.DeviceId == run.deviceId {
		ctx = withPersonStartInRun(ctx, runId, SidecarActionPublish)
	}

	var listener goAppListener
	var result *TlsPublishResult
	// asking twice for one name is one publish, so nothing has to be known of an earlier one
	err = run.outward(ctx, request, need, nil, func(*ApprovalEarlierAct) error {
		var err error
		listener, result, err = run.network.publish(ctx, settings, func() error {
			// once it is granted, before the name opens
			if goAppServesOutside(settings.Audience) {
				return run.taint(ctx, RunTaintServesOutside)
			}
			return nil
		})
		return err
	})
	if err != nil {
		return goAppTlsError(err)
	}
	if permission != nil && 0 < len(result.GrantId) && !slices.Equal(permission.GrantId, result.GrantId) {
		// before the run may be over, so that whoever withdraws the permission ends the grant too
		run.noteGrant(ctx, permission, result.GrantId)
	}
	defer listener.Close()
	open := &goAppOpenName{name: name, published: result}
	forget, err := run.openName(open)
	if err != nil {
		return err
	}
	defer forget()
	answer := &wire.ListenResult{Url: result.Url, Audience: result.Audience}
	if !result.Expires.IsZero() {
		answer.ExpiresMillis = result.Expires.UnixMilli()
	}
	if err := request.answer(answer, nil); err != nil {
		return err
	}
	defer func() {
		run.recordAct("tls.close", name, GoAppActDone, fmt.Sprintf("%d visitors", open.visitorCount.Load()))
	}()
	return run.serveVisitors(ctx, request, open, listener.AcceptContext)
}

// Whether an audience reaches beyond the network's own people.
func goAppServesOutside(audience string) bool {
	return audience != TlsPublishAudienceMembers && audience != TlsPublishAudienceMembersDevice
}

// What the publish's refusals are to the file. The words name nothing of the network that the program didn't say.
func goAppTlsError(err error) error {
	failed := &GoAppError{}
	switch {
	case errors.As(err, &failed):
		return err
	case errors.Is(err, ErrTlsPublishInvalid):
		return newGoAppError(GoAppCodeInvalid, "this name can't be published so", err)
	case errors.Is(err, ErrTlsPublishHostTaken), errors.Is(err, ErrTlsPublishPublished):
		return newGoAppError(GoAppCodeRefused, "the name is taken", err)
	case errors.Is(err, ErrAclRequestNoMatch):
		return newGoAppError(GoAppCodeRefused, "the network's rules don't let this device publish it", err)
	case errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrSidecarGateDenied):
		return newGoAppError(GoAppCodeRefused, "the person didn't allow this", err)
	}
	return newGoAppError(GoAppCodeFailed, "the name couldn't be published", err)
}

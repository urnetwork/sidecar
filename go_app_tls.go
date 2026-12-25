//go:build !ios_extension && !sidecar_http

// A Go app's names at the TLS edge and their connections (DESIGN-COMPUTE.md §58.5, §58.7; WASM-1, WASM-7, WASM-9): the
// streams of the bridge. TLS ends in this app, with the network's key, which the program never sees; what it accepts
// carries plain HTTP/1.1.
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
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A listener or a connection that a run opened. One of the two is set.
type goAppStream struct {
	id       uint64
	thing    string
	listener goAppListener
	conn     net.Conn
	// of a listener: how it is published, and how many visitors it had
	result       *TlsPublishResult
	visitorCount int
}

// A published name: *tlsPublishedListener, or a test's.
type goAppListener interface {
	AcceptContext(ctx context.Context) (net.Conn, error)
	Close() error
}

var errGoAppStream = newGoAppError(GoAppCodeClosed, "that listener or connection is closed", nil)

// Keeps a stream under an id of the run's, false once the run is over or has too many.
func (self *goAppRun) addStream(stream *goAppStream) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return errGoAppEnded
	}
	if self.settings.StreamMaxCount <= len(self.idStreams) {
		return newGoAppError(GoAppCodeOverLimit, "too many connections are open", nil)
	}
	self.lastStreamId += 1
	stream.id = self.lastStreamId
	self.idStreams[stream.id] = stream
	return nil
}

func (self *goAppRun) stream(id uint64) *goAppStream {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.idStreams[id]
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
	if stands, err := self.network.noteGrant(self.sha256, permission.Key, grantId); err != nil {
		self.log.note("the app couldn't note the grant of " + permission.Name + ": it ends by itself")
	} else if !stands {
		if err := self.network.endGrant(context.WithoutCancel(ctx), grantId); err != nil {
			self.log.note("the app couldn't end the grant of " + permission.Name + " yet: it ends by itself")
		}
	}
}

// Ends a stream, once.
func (self *goAppRun) closeStream(stream *goAppStream) {
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.idStreams[stream.id] == stream
		delete(self.idStreams, stream.id)
		return held
	}()
	if !held {
		return
	}
	if stream.conn != nil {
		stream.conn.Close()
		return
	}
	stream.listener.Close()
	self.recordAct("tls.close", stream.thing, GoAppActDone, fmt.Sprintf("%d visitors", stream.visitorCount))
	self.changed()
}

// ur.tls listen.
func goAppTlsListenCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &struct {
		Address        string `json:"address"`
		Audience       string `json:"audience"`
		DurationMillis int64  `json:"durationMillis"`
	}{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	name, namespace, err := ParseSocketName(args.Address)
	if err != nil || namespace != SocketNamespaceTls {
		return nil, nil, newGoAppError(GoAppCodeInvalid, "a name is tls/<port>/<host>, on port 443, 8443, 8883 or 5671", err)
	}
	if args.Audience == "" {
		args.Audience = TlsPublishAudienceMembers
	}
	if _, ok := tlsPublishAudienceOf(args.Audience); !ok || args.DurationMillis < 0 {
		return nil, nil, newGoAppError(GoAppCodeInvalid, "an audience is members, members-device, accounts, invited, link or public", nil)
	}
	if !run.network.canListen() {
		run.stateLock.Lock()
		run.publishDenied = true
		run.stateLock.Unlock()
		run.changed()
		failed := newGoAppError(GoAppCodeCannotListen, "a page in a browser can't publish", nil)
		failed.Devices = run.network.listenDevices()
		return nil, nil, failed
	}
	deviceId := run.deviceId
	need := &goAppNeed{area: goAppAreaTls, thing: name, name: name, deviceId: &deviceId, audience: args.Audience,
		duration: time.Duration(args.DurationMillis) * time.Millisecond}
	if need.host, need.audiences, need.longest, err = run.network.publishChoices(ctx, name); err != nil {
		run.recordAct(request.name(), need.name, GoAppActRefused, "")
		return nil, nil, goAppTlsError(err)
	}
	permission, err := run.need(ctx, request, need)
	if err != nil {
		run.recordAct(request.name(), need.name, goAppOutcomeOf(err), "")
		return nil, nil, err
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
		return nil, nil, goAppTlsError(err)
	}
	if permission != nil && 0 < len(result.GrantId) && !slices.Equal(permission.GrantId, result.GrantId) {
		// before the run may be over, so that whoever withdraws the permission ends the grant too
		run.noteGrant(ctx, permission, result.GrantId)
	}
	stream := &goAppStream{thing: name, listener: listener, result: result}
	if err := run.addStream(stream); err != nil {
		listener.Close()
		return nil, nil, err
	}
	run.active()
	run.changed()
	head := &struct {
		Listener      uint64 `json:"listener"`
		Url           string `json:"url"`
		Audience      string `json:"audience"`
		ExpiresMillis int64  `json:"expiresMillis,omitempty"`
	}{Listener: stream.id, Url: result.Url, Audience: result.Audience}
	if !result.Expires.IsZero() {
		head.ExpiresMillis = result.Expires.UnixMilli()
	}
	return head, nil, nil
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

type goAppStreamArgs struct {
	Id           uint64 `json:"id"`
	MaxByteCount int    `json:"maxByteCount"`
}

// ur.tls accept.
func goAppTlsAcceptCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppStreamArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	stream := run.stream(args.Id)
	if stream == nil || stream.listener == nil {
		return nil, nil, errGoAppStream
	}
	conn, err := stream.listener.AcceptContext(ctx)
	if err != nil {
		if ctx.Err() == nil {
			// the grant ended, or the person took the name back
			run.closeStream(stream)
		}
		return nil, nil, newGoAppError(GoAppCodeClosed, "the name isn't published any more", err)
	}
	accepted := &goAppStream{thing: stream.thing, conn: conn}
	if err := run.addStream(accepted); err != nil {
		conn.Close()
		return nil, nil, err
	}
	run.stateLock.Lock()
	stream.visitorCount += 1
	run.stateLock.Unlock()
	run.active()
	return &struct {
		Id uint64 `json:"id"`
	}{Id: accepted.id}, nil, nil
}

// ur.tls read: at least one byte, or the end.
func goAppTlsReadCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppStreamArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	stream := run.stream(args.Id)
	if stream == nil || stream.conn == nil {
		return nil, nil, errGoAppStream
	}
	content := make([]byte, min(max(args.MaxByteCount, 1), run.settings.StreamByteCount))
	n, err := stream.conn.Read(content)
	if err != nil && !errors.Is(err, io.EOF) && n == 0 {
		return nil, nil, newGoAppError(GoAppCodeClosed, "the connection ended", err)
	}
	return &struct {
		End bool `json:"end,omitempty"`
	}{End: errors.Is(err, io.EOF)}, content[:n], nil
}

// ur.tls write.
func goAppTlsWriteCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppStreamArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	stream := run.stream(args.Id)
	if stream == nil || stream.conn == nil {
		return nil, nil, errGoAppStream
	}
	if run.settings.StreamByteCount < len(request.content) {
		return nil, nil, newGoAppError(GoAppCodeOverLimit, "a write is at most 64 KiB", nil)
	}
	if _, err := stream.conn.Write(request.content); err != nil {
		return nil, nil, newGoAppError(GoAppCodeClosed, "the connection ended", err)
	}
	return nil, nil, nil
}

// ur.tls close: of a listener or a connection. One that is closed already is as wanted.
func goAppTlsCloseCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppStreamArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	if stream := run.stream(args.Id); stream != nil {
		run.closeStream(stream)
	}
	return nil, nil, nil
}

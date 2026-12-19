//go:build !ios_extension && !sidecar_http && !js

// The same private receiver used by the authenticated transport runs on
// a synthetic carried-person link. No socket or live network is opened.
package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// The caller's id, the signer of the sample and the selected writer
// must remain distinct throughout the request.
func TestHarnessRemoteHostsCurrentTarget(t *testing.T) {
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	clock := newHarnessTestClock()
	id := NewId()
	sample := testHarnessHostSample(clock, id)
	h := testHarnessHostPool(t, clock, &sample)
	for _, grant := range []struct {
		receiver, writer Id
		failure          error
	}{
		{receiver: id, writer: id},
		{receiver: Id{}, writer: id, failure: ErrHarnessRpcRefused},
		{receiver: header.SidecarId, writer: id, failure: ErrHarnessRpcRefused},
		{receiver: id, writer: header.SidecarId, failure: ErrHarnessRpcMalformed},
		{receiver: id, writer: Id{}, failure: ErrHarnessRpcRefused},
	} {
		caller, receiver := NewHarnessAttachPipe(header, h.Settings())
		var revoked atomic.Bool
		authorize := func(held HarnessAttachLink) func(context.Context, HarnessAttachLink, Id) error {
			return func(ctx context.Context, link HarnessAttachLink, peer Id) error {
				if revoked.Load() || link != held || peer != header.SidecarId {
					return ErrHarnessRpcRefused
				}
				return ctx.Err()
			}
		}
		func() {
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- h.serveRemoteAttach(ctx, &HarnessRemoteSessionArgs{target: grant.receiver, Link: receiver, Authorize: authorize(receiver)}, Id{}, nil)
			}()
			defer func() { cancel(); caller.Close(); <-done }()
			session, err := newHarnessRemoteEndpoint(ctx, &HarnessRemoteSessionArgs{target: grant.writer, Link: caller, Authorize: authorize(caller)}, HarnessRpcCaller, HarnessRpcModeManage)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if answer, err := session.Call(ctx, NewHarnessRpcCommand("other", HarnessRpcHosts)); answer != nil || !errors.Is(err, ErrHarnessRpcRefused) {
				t.Fatalf("list API read a sample %+v %v", answer, err)
			}
			got, err := session.Hosts(ctx)
			if grant.failure != nil {
				if got != nil || !errors.Is(err, grant.failure) {
					t.Fatalf("grant %+v leaked %+v or got %v", grant, got, err)
				}
				return
			}
			if err != nil || got == nil || got.SidecarId != id || !got.valid() {
				t.Fatalf("verified response %+v, %v", got, err)
			}
			revoked.Store(true)
			if after, err := session.Hosts(ctx); after != nil || !errors.Is(err, ErrHarnessRpcRefused) {
				t.Fatalf("revoked grant %+v, %v", after, err)
			}
		}()
	}
}

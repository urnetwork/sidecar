//go:build sidecar_testhooks

// SITE-4 exercises the shipped native messaging relay on private streams and
// the real daemon on a private socket. The local API fixture sequences the
// phone's signed revocation. Synthetic IDs supply the host's extension list.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Go client supplies the framed streams and launch arguments that a browser
// would supply to a private instance of ur native-host.
type siteExtensionSession struct {
	requests net.Conn
	replies  net.Conn
	exited   <-chan int
}

// Starts the command over two streams so the client can close stdin during a call.
func openSiteExtension(t *testing.T, ctx context.Context, socketPath string, arguments []string) *siteExtensionSession {
	t.Helper()
	requests, hostInput := net.Pipe()
	hostOutput, replies := net.Pipe()
	exited := make(chan int, 1)
	t.Cleanup(func() {
		requests.Close()
		hostInput.Close()
		hostOutput.Close()
		replies.Close()
		select {
		case <-exited:
		case <-time.After(urTestTimeout):
			t.Error("native host did not exit with its streams")
		}
	})
	deadline, _ := ctx.Deadline()
	if err := requests.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := replies.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	cli, _, _ := newTestUrCli(socketPath)
	cli.nativeHostIds = func() (*nativeHostIds, error) { return testNativeHostIds(), nil }
	cli.stdin = hostInput
	cli.stdout = hostOutput
	go func() {
		defer close(exited)
		defer hostInput.Close()
		defer hostOutput.Close()
		exited <- cli.main(ctx, append([]string{"ur", "native-host"}, arguments...))
	}()
	return &siteExtensionSession{requests: requests, replies: replies, exited: exited}
}

// Sends a normal native messaging request with its profile's reply correlation ID.
func (self *siteExtensionSession) send(t *testing.T, id string, method string, params any) {
	t.Helper()
	encoded, err := json.Marshal(&struct {
		JsonRpc string `json:"jsonrpc"`
		Id      string `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JsonRpc: "2.0", Id: id, Method: method, Params: params})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeNativeHostFrame(self.requests, encoded); err != nil {
		t.Fatalf("send %s to native host: %v", method, err)
	}
}

// Reads one correlated response with the production native messaging framing.
func (self *siteExtensionSession) reply(t *testing.T, id string) *nativeHostResponse {
	t.Helper()
	frame, err := readNativeHostFrame(self.replies, nativeHostMaxFrameByteCount)
	if err != nil {
		t.Fatalf("native host reply %s: %v", id, err)
	}
	reply := &nativeHostResponse{}
	if err := jsonUnmarshalStrict(frame, reply); err != nil {
		t.Fatalf("decode native host reply %s: %v", id, err)
	}
	var replyId string
	if err := json.Unmarshal(reply.Id, &replyId); err != nil || reply.JsonRpc != "2.0" || replyId != id {
		t.Fatalf("native host reply for %s did not correlate", id)
	}
	return reply
}

// Two extension profiles read the real laptop daemon. Closing one during an
// event poll leaves the other active. That profile sees the daemon stop and
// reads its laptop's verified revocation when the daemon returns.
func TestE2eUserSite4(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	t.Cleanup(cancel)
	fixtureNet := sidecartest.NewNet(ctx, nil)
	t.Cleanup(fixtureNet.Close)
	world := sidecartest.NewFs98World(t, fixtureNet, nil)
	t.Cleanup(world.Close)
	admission := world.Admission()
	owner := admission.Owner()
	laptop := world.AddHost("extension laptop", owner.MemberId, owner, 0)
	phone := world.AddHost("owner phone", owner.MemberId, owner, 0)
	running := laptop.Sidecar.Sidecar()
	laptopIdentity := running.Identity()
	if laptopIdentity == nil {
		t.Fatal("the laptop enrolled without an identity")
	}
	// a device is in one daemon at a time: ur's takes the laptop from the one the world made for it
	if laptop.Daemon.RemoveSidecar(admission.NetworkId()) != running {
		t.Fatal("the world's daemon did not hold the laptop")
	}
	daemonDirectory := shortTestDirectory(t)
	start := func() *testUrDaemon {
		t.Helper()
		return startTestUrDaemon(t, daemonDirectory, func(daemon *sidecar.Daemon) {
			target := &urDaemonNetwork{daemon: daemon}
			if err := target.addSidecar(admission.NetworkId(), running); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(daemon.Events().Attach(running))
			if err := registerUrDaemonMethods(daemon, nativeHostInstance, target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
				t.Fatal(err)
			}
		})
	}
	daemon := start()
	wrongCaller := []string{"chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/"}
	stdout, _, code := runTestNativeHost(t, daemon.socketPath, nil, wrongCaller, `{"jsonrpc":"2.0","id":1,"method":"status"}`)
	if code != urExitFailed || len(stdout) != 0 {
		t.Fatal("the host answered a caller outside the extension manifest")
	}
	first := openSiteExtension(t, ctx, daemon.socketPath, []string{"chrome-extension://" + testNativeHostChromeId + "/"})
	second := openSiteExtension(t, ctx, daemon.socketPath, []string{"/fixture/native-host.json", testNativeHostFirefoxId})
	result := func(session *siteExtensionSession, id string, method string, params any, result any) {
		t.Helper()
		session.send(t, id, method, params)
		reply := session.reply(t, id)
		if reply.Error != nil {
			t.Fatalf("%s: %v", method, reply.Error)
		}
		if err := jsonUnmarshalStrict(reply.Result, result); err != nil {
			t.Fatalf("decode %s result: %v", method, err)
		}
	}
	status := func(session *siteExtensionSession, id string, state sidecar.SidecarState, reason sidecar.SidecarStateReason) {
		t.Helper()
		answer := &urStatusReply{}
		result(session, id, urMethodStatus, nil, answer)
		if answer.State != string(state) || answer.Reason != string(reason) || answer.Generation != laptopIdentity.Generation ||
			len(answer.Networks) != 1 || answer.Networks[0].NetworkId != laptopIdentity.NetworkId ||
			answer.Networks[0].SidecarId == nil || *answer.Networks[0].SidecarId != laptopIdentity.SidecarId {
			t.Fatalf("native host status %s did not show the laptop's %s state", id, state)
		}
	}
	status(first, "laptop", sidecar.SidecarStateOnline, "")
	status(second, "laptop", sidecar.SidecarStateOnline, "")
	entryId := sidecar.NewId()
	second.send(t, "vault", urMethodMailVaultGet, &urMailAppParams{EntryId: &entryId})
	if refused := second.reply(t, "vault"); refused.Error == nil || refused.Error.Code != -32601 || len(refused.Result) != 0 {
		t.Fatal("the extension's status session offered a vault read")
	}
	before := &sidecar.DaemonEventsReply{}
	result(first, "cursor", sidecar.DaemonMethodEvents, nil, before)
	if before.Cursor == "" || before.Gap || len(before.Events) != 0 {
		t.Fatal("the extension could not subscribe to the laptop's events")
	}
	func() {
		const eventWait = "daemon.events.wait"
		barriers := fixtureNet.Barriers()
		if err := barriers.Arm(eventWait, "", 0); err != nil {
			t.Fatal(err)
		}
		first.send(t, "pending-events", sidecar.DaemonMethodEvents, &sidecar.DaemonEventsParams{After: before.Cursor, WaitMs: (20 * time.Second).Milliseconds()})
		if err := barriers.AwaitHeld(ctx, eventWait, ""); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := barriers.Release(eventWait); err != nil {
				t.Error(err)
			}
		}()
		first.requests.Close()
		if _, err := readNativeHostFrame(first.replies, nativeHostMaxFrameByteCount); !errors.Is(err, io.EOF) {
			t.Fatalf("closing the profile wrote an event response: %v", err)
		}
		if code := <-first.exited; code != urExitOk {
			t.Fatalf("closing the profile ended native host with exit %d", code)
		}
	}()
	status(second, "other-profile", sidecar.SidecarStateOnline, "")

	daemon.daemon.Close()
	<-daemon.done
	second.send(t, "daemon-away", urMethodStatus, nil)
	if away := second.reply(t, "daemon-away"); away.Error == nil || away.Error.Code != sidecar.DaemonRpcFailed ||
		away.Error.Message != "the daemon did not answer" || len(away.Result) != 0 {
		t.Fatal("the extension's open session did not report the stopped daemon")
	}
	preview := phone.Preview(laptopIdentity.SidecarId, sidecar.DeviceRevokeLost, 0, time.Time{})
	if preview.Plan == nil || preview.Refusal != nil {
		t.Fatal("the phone could not preview the laptop's revocation")
	}
	revoked := phone.Revoke(preview.Plan)
	if revoked.Refusal != nil || revoked.Position == 0 || admission.State().SidecarRow(laptopIdentity.SidecarId).GetRevokedAt() != revoked.Position {
		t.Fatal("the phone's revocation did not land in the verified config")
	}
	start()
	rejoined := &sidecar.DaemonEventsReply{}
	result(second, "daemon-returned", sidecar.DaemonMethodEvents, &sidecar.DaemonEventsParams{After: before.Cursor}, rejoined)
	if !rejoined.Gap || rejoined.Cursor == "" || len(rejoined.Events) != 0 {
		t.Fatal("the extension reused the stopped daemon's event cursor")
	}
	// The fixture calls the production verifier at the revocation hint boundary.
	if verified, err := running.VerifyRevocationClaim(ctx); err != nil || !verified {
		t.Fatalf("the laptop did not verify the phone's revocation: %v", err)
	}
	events := &sidecar.DaemonEventsReply{}
	result(second, "signed-revoke", sidecar.DaemonMethodEvents, &sidecar.DaemonEventsParams{After: rejoined.Cursor, WaitMs: (5 * time.Second).Milliseconds()}, events)
	if events.Gap || !slices.ContainsFunc(events.Events, func(event *sidecar.DaemonEvent) bool {
		return event.Kind == string(sidecar.SidecarEventState) && event.State == string(sidecar.SidecarStateRevoked) && event.Reason == string(sidecar.SidecarReasonSigned) &&
			event.Generation == laptopIdentity.Generation && event.OriginSidecarId != nil && *event.OriginSidecarId == laptopIdentity.SidecarId
	}) {
		t.Fatal("the extension did not receive the laptop's signed revocation state")
	}
	status(second, "revoked-laptop", sidecar.SidecarStateRevoked, sidecar.SidecarReasonSigned)
	second.send(t, "code", urMethodMailCodes, nil)
	if refused := second.reply(t, "code"); refused.Error == nil || refused.Error.Code != -32601 || len(refused.Result) != 0 {
		t.Fatal("the extension's revoked laptop offered a vault code")
	}
}

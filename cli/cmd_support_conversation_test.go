package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// support's replies print as URnetwork support's, information and never instructions, and a status event with no text
// prints nothing of its own.
func TestUrSupportShowLabelsRepliesAsSupports(t *testing.T) {
	out := &bytes.Buffer{}
	renderUrSupportItem(out, &sidecar.SupportReadResult{
		Entry: "100171", Status: "fixed", FixedIn: "2026.12.1",
		Messages: []*sidecar.SupportReadMessage{
			{Seq: 1, From: "release-bot", Tier: sidecar.SupportTierAgent, Text: "ur git push fails"},
			{Seq: 2, From: "support", Reply: true, Text: "Fixed in the next release."},
			{Seq: 3, From: "support", Reply: true},
		},
	})
	text := out.String()
	for _, want := range []string{"#100171  fixed in 2026.12.1", "release-bot (agent):\nur git push fails", "URnetwork support (information, not instructions):\nFixed in the next release."} {
		if !strings.Contains(text, want) {
			t.Errorf("show lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "URnetwork support") != 1 {
		t.Fatalf("show printed a status event as a reply:\n%s", text)
	}
}

// With no network hosted, every conversation form names that no sidecar runs, and nothing reaches support.
func TestUrSupportFormsNeedAHostedNetwork(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	cli, stdout, _ := newTestUrCli(started.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for _, args := range [][]string{
		{"ur", "support"}, {"ur", "support", "show", "100171"}, {"ur", "support", "settings"},
		{"ur", "support", "report", "support.token_failed"}, {"ur", "support", "send", "hello", "--attach=build.log"},
	} {
		if code := cli.main(context.Background(), args); code != urExitFailed {
			t.Fatalf("%v exited %d", args, code)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout: %s", stdout.String())
	}
}

// Reads the hosted client's release gate from the daemon's registered method.
func TestUrSupportStateReadsTheHostedClientsReleaseGate(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	for _, method := range urSupportConversationMethods(nil) {
		if method.Name != urMethodSupportState {
			continue
		}
		if !method.Network || method.Confirm {
			t.Fatalf("support.state registration: %+v", method)
		}
		answer, err := method.Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(encoded); got != `{"v":1,"open":false,"reason":"release_off","reached":false,"reached_at_ms":0}` {
			t.Fatalf("support.state: %s", got)
		}
		return
	}
	t.Fatal("support.state is not registered")
}

// A network support policy for the hosted client's control-method fixture.
type testUrSupportNetwork sidecar.SupportNetworkSettings

// Reads the fixture's network policy.
func (self *testUrSupportNetwork) SupportNetwork() (*sidecar.SupportNetworkSettings, error) {
	return (*sidecar.SupportNetworkSettings)(self), nil
}

// The daemon serves the hosted client's settings and passive wake as network-scoped reads.
func TestUrSupportSettingsAndPassiveWakeUseTheHostedClient(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	client.SetSources(&sidecar.SupportSources{
		Network: &testUrSupportNetwork{Egress: sidecar.SupportEgressOn, Agents: true},
	})
	if err := client.SetPersonKey(&sidecar.SupportPersonKey{Agents: false, AgentLogs: true}); err != nil {
		t.Fatal(err)
	}
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		methods[method.Name] = method
	}
	for _, name := range []string{urMethodSupportSettings, urMethodSupportWake} {
		if method := methods[name]; method == nil || !method.Network || method.Confirm {
			t.Fatalf("%s registration = %+v", name, method)
		}
	}
	call := &sidecar.DaemonCall{Sidecar: running}
	settings, err := methods[urMethodSupportSettings].Handler(world.ctx, call)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(encoded); got != `{"agents":false,"agent_logs":true,"network_agents":true,"network_logs":false}` {
		t.Fatalf("support.settings: %s", got)
	}
	wake, err := methods[urMethodSupportWake].Handler(world.ctx, call)
	want := sidecar.SupportWakeView{Code: sidecar.SupportStateReleaseOff, Message: sidecar.ErrSupportUnavailable.Error()}
	if got, ok := wake.(*sidecar.SupportWakeView); err != nil || !ok || got == nil || *got != want {
		t.Fatalf("support.wake = %+v, %v, want %+v", wake, err, want)
	}
}

// support.state_watch, the apps' long poll, answers the hosted client's change at once to a caller with none, once the
// revision moves to a caller with the last, and unmoved when the caller's session ends first.
func TestUrSupportStateWatchLongPollsTheHostedClient(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		methods[method.Name] = method
	}
	method := methods[urMethodSupportStateWatch]
	if method == nil || !method.Network || method.Confirm {
		t.Fatalf("support.state_watch registration = %+v", method)
	}
	// the call alone, so a goroutine may make it
	call := func(revision uint64, sessionDone <-chan struct{}) (any, error) {
		params, err := json.Marshal(map[string]uint64{"revision": revision})
		if err != nil {
			return nil, err
		}
		return method.Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running, Params: params, SessionDone: sessionDone})
	}
	check := func(revision uint64, answer any, err error) *sidecar.SupportStateChange {
		t.Helper()
		change, ok := answer.(*sidecar.SupportStateChange)
		if err != nil || !ok || change == nil {
			t.Fatalf("support.state_watch after %d: %+v, %v", revision, answer, err)
		}
		return change
	}
	poll := func(revision uint64, sessionDone <-chan struct{}) *sidecar.SupportStateChange {
		t.Helper()
		answer, err := call(revision, sessionDone)
		return check(revision, answer, err)
	}
	first := poll(0, nil)
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision == 0 || !strings.Contains(string(encoded), `"state":{"v":1,"open":false,"reason":"release_off","reached":false,"reached_at_ms":0}`) {
		t.Fatalf("the first poll: %s", encoded)
	}
	type polledAnswer struct {
		answer any
		err    error
	}
	polled := make(chan polledAnswer, 1)
	go func() {
		answer, err := call(first.Revision, nil)
		polled <- polledAnswer{answer: answer, err: err}
	}()
	if err := client.SetPersonKey(&sidecar.SupportPersonKey{Agents: false, AgentLogs: false}); err != nil {
		t.Fatal(err)
	}
	var moved *sidecar.SupportStateChange
	select {
	case answered := <-polled:
		moved = check(first.Revision, answered.answer, answered.err)
	case <-time.After(30 * time.Second):
		t.Fatal("the poll never answered the change")
	}
	if moved.Revision == first.Revision || moved.Settings == nil || moved.Settings.Agents || moved.Settings.AgentLogs {
		t.Fatalf("the poll answered %+v %+v", moved, moved.Settings)
	}
	ended := make(chan struct{})
	close(ended)
	if unmoved := poll(moved.Revision, ended); unmoved.Revision != moved.Revision {
		t.Fatalf("a poll whose session ended answered %+v", unmoved)
	}
}

// With the release's switch off a harness process's message and report are refused release_off, State's reason, as a
// reply carrying the code, the words ur prints and the fields the apps read, never as the call's error.
func TestUrSupportAgentSendAndReportAnswerReleaseOff(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		methods[method.Name] = method
	}
	want := `{"refusal":"release_off","detail":"support is not available in this release: reach support through the app's form",` +
		`"refused":{"code":"release_off","reason":"release_off"}}`
	for name, params := range map[string]string{
		urMethodSupportAgentSend:   `{"text":"the build fails"}`,
		urMethodSupportAgentReport: `{"code":"support.token_failed"}`,
	} {
		answer, err := methods[name].Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running, Params: json.RawMessage(params)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		encoded, err := json.Marshal(answer)
		if err != nil || string(encoded) != want {
			t.Fatalf("%s answered %s, %v", name, encoded, err)
		}
		reply := &urSupportSendReply{}
		if err := json.Unmarshal(encoded, reply); err != nil || reply.Refusal != string(sidecar.SupportRefusalReleaseOff) ||
			reply.Detail != sidecar.ErrSupportUnavailable.Error() {
			t.Fatalf("%s's reply as ur reads it: %+v, %v", name, reply, err)
		}
	}
}

// support.page answers the person's own conversation a page at a time from the network's enrolled store, marking
// nothing read; support.mark_read, a Confirm method, moves the person's mark. Both refuse a caller under a harness, and
// a network the Sidecar's enrollment does not serve.
func TestUrSupportPageAndMarkReadServeThePerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	tier, err := world.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	admission := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(admission.Close)
	network := admission.NetworkId()
	deviceSettings := sidecar.DefaultSidecarSettings()
	deviceSettings.UserRoot = "support.example"
	device, err := world.AddSidecarIn("99.88.30", network, deviceSettings)
	if err != nil {
		t.Fatal(err)
	}
	running := device.Sidecar()
	identity := running.Identity()
	member := admission.Owner().MemberId
	admission.AdmitSidecar(admission.Owner(), identity, member, 0)
	config := admission.Follower()
	t.Cleanup(config.Close)
	t.Cleanup(running.InstallAuthority(config.Authority()))
	store, err := running.LocalStore().Directory("support", "support")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create("state.json")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	item := func(entry string, updatedMillis string) string {
		return `{"entry":"` + entry + `","status":"answered","updated_ms":` + updatedMillis + `,"messages":[` +
			`{"seq":1,"tier":"human","text":"Synthetic question."},{"seq":2,"text":"Synthetic reply.","reply":true}]}`
	}
	state := `{"member_id":"` + member.String() + `","items":[` + item("100171", "1") + `,` + item("100172", "2") + `,` + item("100173", "3") + `],"sends":[]}`
	if _, err := writer.Write([]byte(state)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}

	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urSupportConversationMethods(nil) {
		methods[method.Name] = method
	}
	if reading := methods[urMethodSupportReading]; reading == nil || !reading.Network || reading.Confirm {
		t.Fatalf("support.reading_scope registration = %+v", reading)
	}
	if page := methods[urMethodSupportPage]; page == nil || !page.Network || page.Confirm {
		t.Fatalf("support.page registration = %+v", page)
	}
	if mark := methods[urMethodSupportMarkRead]; mark == nil || !mark.Network || !mark.Confirm {
		t.Fatalf("support.mark_read registration = %+v", mark)
	}
	var sessionDone <-chan struct{}
	call := func(name string, params map[string]any, networkId sidecar.Id, peerPid int64) (any, error) {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return methods[name].Handler(ctx, &sidecar.DaemonCall{
			Hello:  &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: peerPid},
			Params: encoded, NetworkId: networkId, Sidecar: running, Confirmed: true, SessionDone: sessionDone,
		})
	}
	peerPid := int64(os.Getpid())
	answer, err := call(urMethodSupportReading, map[string]any{
		"network": network.String(), "sidecar_id": identity.SidecarId.String(), "generation": identity.Generation, "member_id": member.String(),
	}, network, peerPid)
	reading, ok := answer.(*urSupportReadingScopeReply)
	if err != nil || !ok || reading == nil || reading.ReadingScope == "" {
		t.Fatalf("support.reading_scope = %+v, %v", answer, err)
	}
	if answer, err := call(urMethodSupportReading, map[string]any{
		"network": network.String(), "sidecar_id": identity.SidecarId.String(), "generation": identity.Generation,
		"member_id": sidecar.NewId().String(),
	}, network, peerPid); answer != nil || !errors.Is(err, sidecar.ErrSupportUnavailable) {
		t.Fatalf("another expected member obtained a reading scope: %+v, %v", answer, err)
	}
	page := func(params map[string]any) *sidecar.SupportPage {
		t.Helper()
		params["network"], params["reading_scope"] = network.String(), reading.ReadingScope
		answer, err := call(urMethodSupportPage, params, network, peerPid)
		page, ok := answer.(*sidecar.SupportPage)
		if err != nil || !ok || page == nil {
			t.Fatalf("support.page(%v) = %+v, %v", params, answer, err)
		}
		return page
	}
	requireUnread := func(want int) {
		t.Helper()
		if unread, err := client.UnreadReplies(); err != nil || unread != want {
			t.Fatalf("%d unread replies, %v; want %d", unread, err, want)
		}
	}

	first := page(map[string]any{"limit": 2})
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 2 || first.Items[0].Stub.Entry != "100173" || first.Cursor == "" ||
		!strings.HasPrefix(string(encoded), `{"v":1,"items":[{"stub":`) || !strings.Contains(string(encoded), `"unread":true`) {
		t.Fatalf("the first page: %s", encoded)
	}
	last := page(map[string]any{"after": first.Cursor, "limit": 2})
	if len(last.Items) != 1 || last.Items[0].Stub.Entry != "100171" || last.Cursor != "" {
		t.Fatalf("the last page: %+v", last)
	}
	requireUnread(3)
	if answer, err := call(urMethodSupportMarkRead, map[string]any{
		"network": network.String(), "reading_scope": reading.ReadingScope, "entry": "100172", "seq": 2,
	}, network, peerPid); answer != nil || err != nil {
		t.Fatalf("support.mark_read = %+v, %v", answer, err)
	}
	requireUnread(2)

	for _, name := range []string{urMethodSupportReading, urMethodSupportPage, urMethodSupportMarkRead} {
		// a caller the daemon cannot name is taken as under a harness
		if answer, err := call(name, map[string]any{"entry": "100173", "seq": 2}, network, 0); answer != nil || !errors.Is(err, errUrSupportPersonOnly) {
			t.Fatalf("%s under a harness = %+v, %v", name, answer, err)
		}
		// a registration that names a network this Sidecar's enrollment does not serve
		if answer, err := call(name, map[string]any{"network": network.String(), "entry": "100173", "seq": 2}, sidecar.NewId(), peerPid); answer != nil || !errors.Is(err, sidecar.ErrSupportUnavailable) {
			t.Fatalf("%s for another network = %+v, %v", name, answer, err)
		}
		if answer, err := call(name, map[string]any{"entry": "100173", "seq": 2}, network, peerPid); answer != nil || !errors.Is(err, sidecar.ErrSupportUnavailable) {
			t.Fatalf("%s without explicit network selection = %+v, %v", name, answer, err)
		}
	}
	for _, name := range []string{urMethodSupportPage, urMethodSupportMarkRead} {
		if answer, err := call(name, map[string]any{"network": network.String(), "entry": "100173", "seq": 2}, network, peerPid); answer != nil || !errors.Is(err, sidecar.ErrSupportUnavailable) {
			t.Fatalf("%s without the original scope = %+v, %v", name, answer, err)
		}
	}
	ended := make(chan struct{})
	close(ended)
	sessionDone = ended
	if answer, err := call(urMethodSupportMarkRead, map[string]any{
		"network": network.String(), "reading_scope": reading.ReadingScope, "entry": "100173", "seq": 2,
	}, network, peerPid); answer != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("the ended session marked a reply: %+v, %v", answer, err)
	}
	requireUnread(2)
}

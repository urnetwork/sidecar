package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A follow world whose hosts take testUrSupportScopeSettings.
func newTestUrSupportFollowWorld(t *testing.T, networkCount int) *testUrFollowWorld {
	t.Helper()
	return newTestUrFollowWorldWithSettings(t, networkCount, func() *sidecar.SidecarSettings {
		return testUrSupportScopeSettings(sidecar.DefaultSidecarSettings())
	})
}

// settings with the release's support switch off, and with the support scope trying a lock another step holds again at
// once, up to testUrSupportScopeAttemptCount times, for a host on a sidecartest clock: that clock moves only when a test
// moves it, so a wait on it between two attempts (ScopeRetryInterval) would last until the world ends, while a status
// read or a keychain write holds a scope lock a moment at any time.
func testUrSupportScopeSettings(settings *sidecar.SidecarSettings) *sidecar.SidecarSettings {
	settings.Support.ServiceEnabled = false
	settings.Support.ScopeRetryInterval = 0
	settings.Support.ScopeAttemptCount = testUrSupportScopeAttemptCount
	return settings
}

// How many times a test host's support scope looks again, back to back, for a lock another step holds: past a
// keychain write's sync on a loaded machine.
const testUrSupportScopeAttemptCount = 100_000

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
	world := newTestUrSupportFollowWorld(t, 1)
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
	world := newTestUrSupportFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	// SetPersonKey takes the support writer's store scope, which a follow under way holds: the follower stands first
	world.standing(running, world.networks[0])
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
	world := newTestUrSupportFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	// SetPersonKey takes the support writer's store scope, which a follow under way holds: the follower stands first
	world.standing(running, world.networks[0])
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	// this world files its member no vault, where a change of the person's switches would be written, so they stand on this
	// device alone
	client.SetSources(&sidecar.SupportSources{Network: &testUrSupportNetwork{Egress: sidecar.SupportEgressOn, Agents: true}})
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
	for first.Settings == nil || first.Settings.NetworkLogs {
		// what the client published before it took the sources above, whose network allows no logs
		first = poll(first.Revision, nil)
	}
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
	world := newTestUrSupportFollowWorld(t, 1)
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

// Enrolls the owner's device and seals three unread replies under its signed member.
func newTestUrSupportReading(t *testing.T, ctx context.Context) (*sidecar.Sidecar, sidecar.Id) {
	t.Helper()
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	tier, err := world.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	admission := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(admission.Close)
	network := admission.NetworkId()
	deviceSettings := testUrSupportScopeSettings(sidecar.DefaultSidecarSettings())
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
	return running, member
}

// Support pages and confirmed marks go through the same local daemon as ur support. The command sees the
// selected reply change only after confirmation, and an explicit show still marks the reply it prints.
func TestUrSupportPageAndMarkReadThroughDaemon(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	running, member := newTestUrSupportReading(t, ctx)
	identity := running.Identity()
	network := identity.NetworkId.String()
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, nil)
	if err := started.daemon.AddSidecar(identity.NetworkId, running); err != nil {
		t.Fatal(err)
	}
	target := &urDaemonNetwork{daemon: started.daemon}
	if err := registerUrDaemonMethods(started.daemon, "test", target, osKeyStoreKeyFile,
		func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.cwd = func() (string, error) { return directory, nil }
	state := func() []byte {
		t.Helper()
		store, err := running.LocalStore().Directory("support", "support")
		if err != nil {
			t.Fatal(err)
		}
		reader, err := store.Open("state.json")
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	list := func(newest, middle, oldest int) {
		t.Helper()
		stdout.Reset()
		if code := cli.main(ctx, []string{"ur", "support", "--json", "--network=" + network}); code != urExitOk || stderr.Len() != 0 {
			t.Fatalf("ur support exited %d with %d bytes on stderr", code, stderr.Len())
		}
		var reply urSupportListReply
		if err := json.Unmarshal(stdout.Bytes(), &reply); err != nil || len(reply.Items) != 3 || strings.Contains(stdout.String(), "Synthetic") {
			t.Fatalf("expected three stubs without message text, got %d items, %v", len(reply.Items), err)
		}
		want := []int{newest, middle, oldest}
		for i, entry := range []string{"100173", "100172", "100171"} {
			item := reply.Items[i]
			if item == nil || item.Entry != entry || item.Replies != 1 || item.UnreadReplies != want[i] {
				t.Fatalf("unexpected entry or unread count at list position %d", i)
			}
		}
	}
	before := state()
	list(1, 1, 1)

	// The app methods travel over control sessions. The daemon resolves the network and obtains the peer pid.
	scope := &urSupportParams{
		Network: network, SidecarId: identity.SidecarId.String(), Generation: identity.Generation, MemberId: member,
	}
	var reading urSupportReadingScopeReply
	if err := cli.callDaemon(ctx, urMethodSupportReading, scope, false, &reading); err != nil || reading.ReadingScope == "" {
		t.Fatalf("opening the reading scope failed, %v", err)
	}
	page := func(after string, entries ...string) *sidecar.SupportPage {
		t.Helper()
		params := &urSupportParams{Network: network, ReadingScope: reading.ReadingScope, After: after, Limit: 2}
		var result sidecar.SupportPage
		if err := cli.callDaemon(ctx, urMethodSupportPage, params, false, &result); err != nil {
			t.Fatal(err)
		}
		if result.V != 1 || len(result.Items) != len(entries) {
			t.Fatalf("page version %d with %d items", result.V, len(result.Items))
		}
		for i, entry := range entries {
			item := result.Items[i]
			if item == nil || item.Stub == nil || item.Stub.Entry != entry || len(item.Messages) != 2 {
				t.Fatalf("unexpected item at page position %d", i)
			}
			reply := item.Messages[1]
			if reply == nil || reply.SupportReadMessage == nil || !reply.Reply || reply.Seq != 2 || reply.Text != "Synthetic reply." {
				t.Fatalf("missing reply at page position %d", i)
			}
		}
		return &result
	}
	first := page("", "100173", "100172")
	if first.Cursor == "" || !first.Items[0].Messages[1].Unread || !first.Items[1].Messages[1].Unread {
		t.Fatal("the first page lost its cursor or an unread reply")
	}
	if last := page(first.Cursor, "100171"); last.Cursor != "" || !last.Items[0].Messages[1].Unread {
		t.Fatal("the last page lost its unread reply or returned a further cursor")
	}
	list(1, 1, 1)
	if !bytes.Equal(state(), before) {
		t.Fatal("listing or paging changed the stored conversation")
	}

	shown := first.Items[1]
	mark := urSupportParams{
		Network: network, ReadingScope: reading.ReadingScope, Entry: shown.Stub.Entry, Seq: shown.Messages[1].Seq,
	}
	refuse := func(params urSupportParams, confirmed bool, code int) {
		t.Helper()
		err := cli.callDaemon(ctx, urMethodSupportMarkRead, &params, confirmed, nil)
		var refusal *sidecar.DaemonRpcError
		if !errors.As(err, &refusal) || refusal.Code != code {
			t.Fatalf("expected read mark refusal %d, got %v", code, err)
		}
		if !bytes.Equal(state(), before) {
			t.Fatalf("read mark refusal %d changed the stored conversation", code)
		}
	}
	refuse(mark, false, sidecar.DaemonRpcConfirmationRequired)
	other := mark
	other.Network = sidecar.NewId().String()
	refuse(other, true, sidecar.DaemonRpcFailedPrecondition)
	other = mark
	other.ReadingScope = sidecar.NewId().String()
	refuse(other, true, sidecar.DaemonRpcFailed)
	list(1, 1, 1)
	if err := cli.callDaemon(ctx, urMethodSupportMarkRead, &mark, true, nil); err != nil {
		t.Fatal(err)
	}
	list(1, 0, 1)
	again := page("", "100173", "100172")
	if !again.Items[0].Messages[1].Unread || again.Items[1].Messages[1].Unread {
		t.Fatal("the page disagrees with the command about the marked reply")
	}

	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "support", "show", "100171", "--json", "--network=" + network}); code != urExitOk ||
		stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("ur support show exited %d with %d bytes on stdout and %d on stderr", code, stdout.Len(), stderr.Len())
	}
	var item sidecar.SupportReadResult
	if err := json.Unmarshal(tty.written.Bytes(), &item); err != nil || item.Entry != "100171" || len(item.Messages) != 2 ||
		item.Messages[1] == nil || !item.Messages[1].Reply || item.Messages[1].Text != "Synthetic reply." {
		t.Fatalf("ur support show did not print the selected reply on the terminal, %v", err)
	}
	list(1, 0, 0)
}

// support.page answers the person's own conversation a page at a time from the network's enrolled store, marking
// nothing read; support.mark_read, a Confirm method, moves the person's mark. Both refuse a caller under a harness, and
// a network the Sidecar's enrollment does not serve.
func TestUrSupportPageAndMarkReadServeThePerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	running, member := newTestUrSupportReading(t, ctx)
	identity := running.Identity()
	network := identity.NetworkId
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

// Show a scoped refusal without implying that the whole member is paused.
func TestUrSupportListShowsThePausedSender(t *testing.T) {
	cli, out, _ := newTestUrCli("")
	renderUrSupportList(cli, &urSupportListReply{Items: []*sidecar.SupportItemStub{
		{Status: "not_sent", Hold: sidecar.SupportHoldPaused}, {Status: "sending"}, {Status: "not_sent", Hold: sidecar.SupportHoldSecret},
		{Status: "sending", Hold: sidecar.SupportHoldUnscanned},
	}})
	if strings.Count(out.String(), "scan_unavailable") != 1 {
		t.Fatal("the list does not say why a message that cannot be scanned waits")
	}
	if !strings.Contains(out.String(), "so it waits here and is tried again by itself") || strings.Contains(out.String(), "no longer tried") {
		t.Fatalf("a message that waits to be scanned: %s", out.String())
	}
	if strings.Count(out.String(), "secret_in_message") != 1 {
		t.Fatal("the list does not say why a message with a hidden value was not sent")
	}
	if strings.Count(out.String(), "support_paused") != 1 || !strings.Contains(out.String(), "not_sent") {
		t.Fatal("sender pause was hidden or applied to another draft")
	}
	// given up while it could still not be scanned
	cli, out, _ = newTestUrCli("")
	renderUrSupportList(cli, &urSupportListReply{Items: []*sidecar.SupportItemStub{{Status: "not_sent", Hold: sidecar.SupportHoldUnscanned}}})
	if strings.Contains(out.String(), "tried again") || !strings.Contains(out.String(), "so it is no longer tried and remains on this device") {
		t.Fatalf("a message given up unscanned: %s", out.String())
	}
}

// What ur support prints of a message's client_ref has dashes, in its lines and in its JSON (DESIGN-COMPUTE §31.5).
func TestUrSupportWritesClientRefsWithDashes(t *testing.T) {
	clientRef := strings.Repeat("ab", 16)
	written := sidecar.ToolIdTextOf(clientRef)
	answers := map[string]any{
		urMethodSupportCaller: &urSupportCallerReply{},
		urMethodSupportReport: &urSupportSendReply{Result: &sidecar.SupportSendResult{Outcome: sidecar.SupportOutcomeQueued, ClientRef: clientRef}},
		urMethodSupportList: &urSupportListReply{
			Items:  []*sidecar.SupportItemStub{{Waiting: []string{clientRef}, NotSent: []string{clientRef}, Approval: []string{clientRef}}},
			Outbox: []*sidecar.SupportPageOutbox{{ClientRef: clientRef, State: "sending"}},
		},
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, answer := range answers {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: name == urMethodSupportReport,
				Handler: func(context.Context, *sidecar.DaemonCall) (any, error) { return answer, nil }}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(t.Context(), []string{"ur", "support", "report", "daemon.started"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "(client_ref "+written+")") {
		t.Fatalf("exit %d: %s%s", code, stdout, stderr)
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "support", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if out := stdout.String(); strings.Count(out, `"`+written+`"`) != 4 || strings.Contains(out, clientRef) {
		t.Fatalf("the list reads %s", out)
	}
}

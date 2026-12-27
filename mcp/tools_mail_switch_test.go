//go:build !js && !ios && !android && !sdk_mobile_bind

// The person's mcp_mail switch over MCP (tools_mail_switch.go; QD-1658, S-REACH-4): while it is off every MCP session,
// whatever its harness, is refused mail_list, mail_read, calendar_list and both ur://mail families, read and
// subscription alike, before anything is read or tainted; an address's lease tells no session of mail that comes while
// it is off; the search tools leave mail out; and on, the default, each is served as before. The switch reads off where
// the models key does not read and refuses where it cannot be read now.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The refusal's words every off answer carries.
const testMcpMailOffWords = "mcp_mail is off"

// Both enclave roles are refused by the MCP admission check, but for a dedicated import's own enclave. A normal member
// device can use the person's switch.
func TestEnclaveMcpAdmissionRefusesMailAndCalendars(t *testing.T) {
	memberId := sidecar.NewId()
	tagIds := [][]byte{sidecar.EnclaveTagAtom().Bytes(), sidecar.EnclaveIdTagAtom(sidecar.NewId()).Bytes()}
	cases := []struct {
		name string
		row  *bridge.SidecarRow
		// the daemon is a dedicated import's
		imported bool
		want     error
	}{
		{name: "agents incarnation", row: &bridge.SidecarRow{
			TagIds: tagIds, MemberId: memberId.Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
		}, want: errMcpMailCalendarEnclave},
		{name: "import's incarnation", imported: true, row: &bridge.SidecarRow{
			TagIds: tagIds, MemberId: memberId.Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
		}},
		{name: "indexer incarnation", row: &bridge.SidecarRow{TagIds: tagIds}, want: errMcpMailCalendarEnclave},
		{name: "indexer incarnation as an import", imported: true, row: &bridge.SidecarRow{TagIds: tagIds}, want: errMcpMailCalendarEnclave},
		{name: "member device", row: &bridge.SidecarRow{MemberId: memberId.Bytes()}},
		{name: "revoked device", row: &bridge.SidecarRow{MemberId: memberId.Bytes(), RevokedAt: 1}, want: errMcpMailSwitchUnavailable},
		{name: "unverified", want: errMcpMailSwitchUnavailable},
	}
	for _, c := range cases {
		if got := mcpMailCalendarAdmissionCheck(c.row, c.imported); !errors.Is(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A network of an enclave's container, which holds its person's mailbox closed.
type testMcpContainerNetwork struct {
	*fakeMcpToolNetwork
	closed error
}

// See mcpContainerNetwork.
func (self *testMcpContainerNetwork) McpContainerMailbox() error {
	return self.closed
}

// The container of an enclave that is no import's is refused its person's mailbox by its repo too, beside any repo it
// may read, and every other host's call goes on to its guard and grants (DESIGN-COMPUTE §7.8, §11.4).
func TestContainerReachesNoMailbox(t *testing.T) {
	network := newFakeMcpToolNetwork(nil)
	mailbox, open := sidecar.NewId(), sidecar.NewId()
	network.repoKinds[mailbox] = protocol.RepoKind_REPO_KIND_MAILBOX
	network.repoKinds[open] = protocol.RepoKind_REPO_KIND_GENERAL
	access := func(repoId sidecar.Id) McpAccess {
		return McpAccess{Action: protocol.AclAction_ACL_ACTION_READ, Resource: sidecar.AclResource{Kind: sidecar.AclResourceRepo, RepoId: repoId}}
	}
	container := &testMcpContainerNetwork{fakeMcpToolNetwork: network, closed: errMcpMailCalendarEnclave}
	if err := mcpContainerMailbox(container, access(open), access(mailbox)); !errors.Is(err, errMcpMailCalendarEnclave) {
		t.Errorf("the container's call of the mailbox answered %v", err)
	}
	if err := mcpContainerMailbox(container, access(open)); err != nil {
		t.Errorf("the container's call of a repo it reads answered %v", err)
	}
	for _, other := range []McpToolNetwork{network, &testMcpContainerNetwork{fakeMcpToolNetwork: network}} {
		if err := mcpContainerMailbox(other, access(mailbox)); err != nil {
			t.Errorf("a device's own call of the mailbox answered %v", err)
		}
	}
	// a daemon with no verified admission says nothing of a container: its policy is not installed, which refuses it
	if err := (&mcpSidecarNetwork{Sidecar: &sidecar.Sidecar{}}).McpContainerMailbox(); err != nil {
		t.Errorf("an unverified host answered %v", err)
	}
}

// The evs calls of an enclave's container, which holds its person's mailbox closed.
type testMcpContainerEvs struct {
	*fakeMcpEvsNetwork
}

// See mcpContainerNetwork.
func (self *testMcpContainerEvs) McpContainerMailbox() error {
	return errMcpMailCalendarEnclave
}

// The evs tools and ur://evs hold to it: a device's own harness reads a path of the mailbox, and the container's harness
// neither reads nor writes one, while a repo beside it answers.
func TestContainerEvsCallsReachNoMailbox(t *testing.T) {
	const version = "2025-11-25"
	const path, words = "notes/a.md", "a synthetic note"
	env := newTestEvsToolEnv(t)
	mailbox, open := env.general, env.vault
	env.tools.repoKinds[mailbox] = protocol.RepoKind_REPO_KIND_MAILBOX
	env.tools.repoKinds[open] = protocol.RepoKind_REPO_KIND_GENERAL
	for _, repoId := range []sidecar.Id{mailbox, open} {
		env.put(repoId, path, words, env.tools.identity.SidecarId)
	}
	calls := func(conn *testMcpConn, repoId sidecar.Id) map[string]*testMcpResponse {
		return map[string]*testMcpResponse{
			"evs_read":  env.callTool(conn, version, "evs_read", map[string]any{"repo": repoId.String(), "path": path}),
			"evs_write": env.callTool(conn, version, "evs_write", map[string]any{"repo": repoId.String(), "path": "notes/b.md", "content": words, "base_version": 0}),
			"ur://evs":  conn.call("resources/read", map[string]any{"uri": McpEvsUri(repoId, path)}),
		}
	}
	for name, answer := range calls(env.conn(version), mailbox) {
		if answer.Error != nil {
			t.Fatalf("a device's own %s of its mailbox answered %s", name, answer.Error.Message)
		}
	}
	env.daemon.hostNetwork(env.networkId, &testMcpContainerEvs{fakeMcpEvsNetwork: env.evs})
	conn := env.conn(version)
	for name, answer := range calls(conn, mailbox) {
		if answer.Error == nil || answer.Error.Code != McpCodeRefused || !strings.Contains(answer.Error.Message, "private_container") {
			t.Errorf("the container's %s of the mailbox answered %s, %+v", name, answer.Result, answer.Error)
		}
	}
	if answer := calls(conn, open)["evs_read"]; answer.Error != nil || !strings.Contains(string(answer.Result), words) {
		t.Errorf("the container's evs_read of a repo beside it answered %s, %+v", answer.Result, answer.Error)
	}
}

// A hosted daemon with no verified admission cannot reach either the mailbox switch or the calendar core via MCP.
func TestHostedMcpMailCalendarNeedsVerifiedAdmission(t *testing.T) {
	network := &mcpSidecarNetwork{Sidecar: &sidecar.Sidecar{}}
	if err := network.McpMailSwitch(t.Context()); !errors.Is(err, errMcpMailSwitchUnavailable) {
		t.Fatalf("mail switch on an unverified host: %v", err)
	}
	if core, err := mcpCalendarToolsOf(&McpCall{Network: network}); core != nil || !errors.Is(err, errMcpMailSwitchUnavailable) {
		t.Fatalf("calendar core on an unverified host: %v, %v", core, err)
	}
}

// While the switch is off, mail_list, mail_read (by id and by hit), and ur://mail's two families, each read and each
// subscription, are refused before the mail client is reached, and no run is tainted; turned on, each is served, the
// outside mail tainting the run as before.
func TestMcpMailSwitchOffRefusesMail(t *testing.T) {
	env := newTestMailToolEnv(t)
	address := testMailAddress("sales")
	env.mail.aliases = []*sidecar.MailAddressLookup{{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Address: address, MailboxRepoId: env.mailbox}}
	entry, read := env.message("buyer@outside.example", "an order", "ten crates", false)
	env.mail.setPage("", entry)
	env.mail.setPage(address, entry)
	messageId, _ := sidecar.IdFromBytes(read.Entry.GetId())
	messageUri := McpMailMessageUri(env.mailbox, sidecar.MailYearMonthOf(read.Entry.GetTime()), messageId)

	env.tools.setMcpMail(errMcpMailOff)
	conn := env.conn("2025-11-25")
	for _, response := range []*testMcpResponse{
		env.callTool(conn, "2025-11-25", "mail_list", map[string]any{}),
		env.callTool(conn, "2025-11-25", "mail_list", map[string]any{"alias": address, "unread": true}),
		env.callTool(conn, "2025-11-25", "mail_read", map[string]any{"id": testMailIdOf(read)}),
		env.callTool(conn, "2025-11-25", "mail_read", map[string]any{"hit": "hit-of-no-search"}),
		conn.call("resources/read", map[string]any{"uri": McpMailUri(address)}),
		conn.call("resources/read", map[string]any{"uri": messageUri}),
		conn.call("resources/subscribe", map[string]any{"uri": McpMailUri(address)}),
		conn.call("resources/subscribe", map[string]any{"uri": messageUri}),
	} {
		wantMcpError(t, response, McpCodeRefused, testMcpMailOffWords)
	}
	env.mail.stateLock.Lock()
	listed, reads := len(env.mail.listed), len(env.mail.reads)
	env.mail.stateLock.Unlock()
	if listed != 0 || reads != 0 {
		t.Fatalf("the client was reached while off: %d lists, %d reads", listed, reads)
	}
	if env.taintedOnDisk(env.runId) {
		t.Fatal("a refused call tainted its run")
	}

	// mail_send, mail_aliases and the alias tools read no message: the switch is not theirs
	if response := env.callTool(conn, "2025-11-25", "mail_aliases", map[string]any{}); response.Error != nil {
		t.Fatalf("mail_aliases while off: %s", response.Error.Message)
	}

	env.tools.setMcpMail(nil)
	page, _ := testMailData[mcpMailListOut](t, env.callTool(conn, "2025-11-25", "mail_list", map[string]any{}))
	if len(page.Messages) != 1 || !env.taintedOnDisk(env.runId) {
		t.Fatalf("on: the page %+v", page)
	}
	shown, _ := testMailData[mcpMailReadOut](t, env.callTool(conn, "2025-11-25", "mail_read", map[string]any{"id": testMailIdOf(read)}))
	if !strings.Contains(shown.Text, "ten crates") {
		t.Fatalf("on: the read %+v", shown)
	}
	for _, uri := range []string{McpMailUri(address), messageUri} {
		if response := conn.call("resources/read", map[string]any{"uri": uri}); response.Error != nil {
			t.Fatalf("on: reading %s: %s", uri, response.Error.Message)
		}
		if response := conn.call("resources/subscribe", map[string]any{"uri": uri}); response.Error != nil {
			t.Fatalf("on: subscribing %s: %s", uri, response.Error.Message)
		}
	}
}

// The switch is the person's, not a harness's: a Cursor session and a Codex session are refused while it is off as a
// Claude Code session is, and served once it is on, with no install having asked anything.
func TestMcpMailSwitchHoldsForEveryHarness(t *testing.T) {
	env := newTestMailToolEnv(t)
	entry, read := env.message(testMailAddress("ana"), "Dinner", "Dinner on Friday.", true)
	env.mail.setPage("", entry)
	for _, kind := range []string{sidecartest.FakeHarnessGrok, sidecartest.FakeHarnessCodex} {
		harness := env.harness(kind)
		if err := harness.SessionStart(kind+" session", "startup"); err != nil {
			t.Fatal(err)
		}
		conn := startTestMcpConn(t, env.server, harness.RelayHello("builder"))
		conn.initialize("2025-11-25")
		env.tools.setMcpMail(errMcpMailOff)
		wantMcpError(t, env.callTool(conn, "2025-11-25", "mail_read", map[string]any{"id": testMailIdOf(read)}), McpCodeRefused, testMcpMailOffWords)
		wantMcpError(t, env.callTool(conn, "2025-11-25", "mail_list", map[string]any{}), McpCodeRefused, testMcpMailOffWords)
		env.tools.setMcpMail(nil)
		if response := env.callTool(conn, "2025-11-25", "mail_read", map[string]any{"id": testMailIdOf(read)}); response.Error != nil {
			t.Fatalf("%s on: %s", kind, response.Error.Message)
		}
	}
}

// The closed readings: a key that does not read refuses as off does, with its own words; a key that cannot be read now
// answers unavailable, retryable; a network that reads no models key is refused; and the hosted Sidecar's reading of
// the key: absent or true on, false off.
func TestMcpMailSwitchClosedReadings(t *testing.T) {
	env := newTestMailToolEnv(t)
	conn := env.conn("2025-11-25")
	env.tools.setMcpMail(errMcpMailSwitchUnreadable)
	wantMcpError(t, env.callTool(conn, "2025-11-25", "mail_list", map[string]any{}), McpCodeRefused, "models key does not read")
	env.tools.setMcpMail(errMcpMailSwitchUnavailable)
	response := env.callTool(conn, "2025-11-25", "mail_list", map[string]any{})
	wantMcpError(t, response, McpCodeUnavailable, "cannot be read now")
	// a cause the reader names never reaches the session
	env.tools.setMcpMail(errors.New("vault read failed at synthetic-path"))
	response = env.callTool(conn, "2025-11-25", "mail_list", map[string]any{})
	wantMcpError(t, response, McpCodeUnavailable, "cannot be read now")
	if strings.Contains(response.Error.Message, "synthetic-path") {
		t.Fatalf("a cause reached the session: %s", response.Error.Message)
	}
	if err := mcpMailSwitchOf(t.Context(), struct{}{}); err != errMcpMailSwitchUnavailable {
		t.Fatalf("a network that reads no key: %v", err)
	}
	if err := mcpMailSwitchCheck(t.Context(), nil); err != errMcpNoCall {
		t.Fatalf("no call: %v", err)
	}

	on, off := true, false
	for _, c := range []struct {
		read *sidecar.HarnessModelsKeyRead
		err  error
		want error
	}{
		{read: &sidecar.HarnessModelsKeyRead{Key: &sidecar.HarnessModelsKey{}}, want: nil},
		{read: &sidecar.HarnessModelsKeyRead{Key: &sidecar.HarnessModelsKey{McpMail: &on}}, want: nil},
		{read: &sidecar.HarnessModelsKeyRead{Key: &sidecar.HarnessModelsKey{McpMail: &off}}, want: errMcpMailOff},
		// an unreadable key holds the defaults, which would read on: the closed reading refuses
		{read: &sidecar.HarnessModelsKeyRead{Key: &sidecar.HarnessModelsKey{}, Unreadable: true}, want: errMcpMailSwitchUnreadable},
		{err: sidecar.ErrSidecarNoIdentity, want: errMcpMailSwitchUnavailable},
		{read: nil, want: errMcpMailSwitchUnavailable},
		{read: &sidecar.HarnessModelsKeyRead{}, want: errMcpMailSwitchUnavailable},
	} {
		if got := mcpMailSwitchOfKey(c.read, c.err); got != c.want {
			t.Errorf("%+v, %v: %v, want %v", c.read, c.err, got, c.want)
		}
	}
}

// calendar_list is refused while the switch is off, before the core opens a link or taints the run; on, the call
// reaches the core, whose own refusal (the link's disclosure) answers; and calendar_add, a write, is not the switch's.
func TestMcpCalendarListRefusedWhileMailOff(t *testing.T) {
	env := newTestMcpCalendarEnv(t, testMcpCalendarNoTransport)
	env.links.add(testMcpCalendarGoogleLink("work"), "")
	start := env.clock.Now().UTC()
	window := map[string]any{"start": start.Format("2006-01-02T15:04:05Z07:00"), "end": start.AddDate(0, 0, 7).Format("2006-01-02T15:04:05Z07:00")}
	env.tools.setMcpMail(errMcpMailOff)
	wantMcpError(t, env.call(sidecar.CalendarToolList, window), McpCodeRefused, testMcpMailOffWords)
	if env.links.openedCount() != 0 {
		t.Fatalf("%d links opened while off", env.links.openedCount())
	}
	runs, _ := env.network.Runs()
	if runs.Tainted(env.runId) {
		t.Fatal("a refused calendar_list tainted its run")
	}
	add := env.call(sidecar.CalendarToolAdd, map[string]any{"calendar": "work",
		"events": []any{map[string]any{"title": "Offsite", "start": "2030-01-02T09:00:00+01:00"}}})
	if add.Error == nil || strings.Contains(add.Error.Message, testMcpMailOffWords) || !strings.HasPrefix(add.Error.Message, "disclosure_required:") {
		t.Fatalf("calendar_add while off: %s %+v", add.Result, add.Error)
	}
	env.tools.setMcpMail(nil)
	listed := env.call(sidecar.CalendarToolList, window)
	if listed.Error == nil || !strings.HasPrefix(listed.Error.Message, "disclosure_required:") {
		t.Fatalf("calendar_list on: %s %+v", listed.Result, listed.Error)
	}
}

// While the switch is off, the search tools' guard on hits leaves out every hit in a mailbox's and a group inbox's mail
// families, and nothing else it would admit; on, mail hits are admitted as before (TestSearchToolGuardsRepoAndHits).
func TestSearchLeavesOutMailWhileMailOff(t *testing.T) {
	search := &testMcpSearch{}
	env := newTestSearchToolEnv(t, search)
	mailbox, general := sidecar.NewId(), sidecar.NewId()
	env.tools.stateLock.Lock()
	env.tools.repoKinds[mailbox] = protocol.RepoKind_REPO_KIND_MAILBOX
	env.tools.repoKinds[general] = protocol.RepoKind_REPO_KIND_GENERAL
	env.tools.stateLock.Unlock()
	conn := env.conn("2025-06-18")
	admitOf := func(off bool) func(repoId sidecar.Id, path string) bool {
		t.Helper()
		if response := env.callTool(conn, "2025-06-18", "search", map[string]any{"query": "order"}); response.Error != nil {
			t.Fatalf("search: %s", response.Error.Message)
		}
		envs := search.recorded()
		if len(envs) == 0 || envs[len(envs)-1].Admit == nil {
			t.Fatal("the search ran with no guard on its hits")
		}
		if envs[len(envs)-1].ExcludeMail != off {
			t.Fatal("the switch did not govern exclusion by document kind")
		}
		return envs[len(envs)-1].Admit
	}
	env.tools.setMcpMail(errMcpMailOff)
	admit := admitOf(true)
	for _, path := range []string{"m/202611/01/x", "r/202611/x", "i/x", "f/x"} {
		if admit(mailbox, path) || admit(general, path) {
			t.Errorf("a mail hit at %s was admitted while off", path)
		}
	}
	if !admit(general, "notes/order.md") || !admit(mailbox, "x/not-mail") {
		t.Error("a hit that is no mail was left out while off")
	}
	env.tools.setMcpMail(nil)
	if admit := admitOf(false); !admit(mailbox, "m/202611/01/x") {
		t.Error("a mail hit was left out while on")
	}
}

// A hosted mail network whose switch tells the test each time it is read.
type testMailSwitchWatchedNetwork struct {
	*fakeMcpMailNetwork
	stateLock sync.Mutex
	read      chan struct{}
}

func (self *testMailSwitchWatchedNetwork) McpMailSwitch(ctx context.Context) error {
	answer := self.fakeMcpMailNetwork.McpMailSwitch(ctx)
	self.stateLock.Lock()
	read := self.read
	self.stateLock.Unlock()
	if read != nil {
		read <- struct{}{}
	}
	return answer
}

// Waits for one read of the switch.
func (self *testMailSwitchWatchedNetwork) awaitRead(t *testing.T) {
	t.Helper()
	select {
	case <-self.read:
	case <-time.After(mcpTestTimeout):
		t.Fatal("the switch was not read")
	}
}

// The uris of conn's resources/updated notifications, in order.
func testResourceUpdates(conn *testMcpConn) []string {
	conn.stateLock.Lock()
	notifications := append([]json.RawMessage{}, conn.notifications...)
	conn.stateLock.Unlock()
	uris := []string{}
	for _, notification := range notifications {
		parsed := struct {
			Method string `json:"method"`
			Params struct {
				Uri string `json:"uri"`
			} `json:"params"`
		}{}
		json.Unmarshal(notification, &parsed)
		if parsed.Method == "notifications/resources/updated" {
			uris = append(uris, parsed.Params.Uri)
		}
	}
	return uris
}

// An address's lease tells no session of mail that comes while the switch is off, and tells it again once it is on.
// The lease reads the switch at each rise of the hint before it would notify, so once it has read it for a second rise,
// any notification of the first is queued already; a marker notified then, a message's uri, which no lease holds and
// which sorts after the address's, so the sender's sorted batches put a queued update of the address first, goes out
// after it: an update of the address before the marker's is the leak.
func TestMailAddressLeaseQuietWhileOff(t *testing.T) {
	env := newTestMailToolEnv(t)
	watched := &testMailSwitchWatchedNetwork{fakeMcpMailNetwork: env.mailNetwork}
	env.daemon.hostNetwork(env.networkId, watched)
	alpha := testMailAddress("alpha")
	env.mail.aliases = []*sidecar.MailAddressLookup{{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Address: alpha, MailboxRepoId: env.mailbox}}
	alphaUri := McpMailUri(alpha)
	markerRepoId, err := sidecar.IdFromBytes([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if err != nil {
		t.Fatal(err)
	}
	markerUri := McpMailMessageUri(markerRepoId, sidecar.MailYearMonthOf(testMailTimeMillis), sidecar.NewId())
	if !(alphaUri < markerUri) {
		t.Fatalf("the marker %s must sort after the address %s", markerUri, alphaUri)
	}
	conn := env.conn("2025-11-25")
	for _, uri := range []string{alphaUri, markerUri} {
		if response := conn.call("resources/subscribe", map[string]any{"uri": uri}); response.Error != nil {
			t.Fatalf("subscribe %s: %s", uri, response.Error.Message)
		}
	}
	watched.stateLock.Lock()
	watched.read = make(chan struct{}, 16)
	watched.stateLock.Unlock()

	env.tools.setMcpMail(errMcpMailOff)
	rise := func() { env.mail.hints.Update(func(revision uint64) uint64 { return revision + 1 }) }
	rise()
	watched.awaitRead(t)
	rise()
	watched.awaitRead(t)
	env.resources.Notify(markerUri)
	testAwaitResourceUpdated(t, conn, markerUri)
	for _, uri := range testResourceUpdates(conn) {
		if uri == markerUri {
			break
		}
		if uri == alphaUri {
			t.Fatal("a lease told a session of mail that came while the switch was off")
		}
	}

	env.tools.setMcpMail(nil)
	rise()
	watched.awaitRead(t)
	testAwaitResourceUpdated(t, conn, alphaUri)
}

//go:build ur_app_world && sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// What the filled world of app_world_test.go holds, and the pages it leaves empty with why.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The longest session's entries, and how many are journaled at a time.
const (
	testAppWorldLongSessionCount = 2_000
	testAppWorldJournalBatch     = 500
)

// How long after the world is ready the phone denies one request.
const testAppWorldElsewhereAfter = time.Minute

// The pages of the apps in the filled state. One with a method is asked it over the socket before the world is ready:
// its list must hold at least count rows.
type testAppWorldPage struct {
	name   string
	part   string
	fill   string
	empty  string
	method string
	params func(world *testAppWorld, client *sidecar.DaemonClient) (any, error)
	// asked as the person's own confirmed act
	confirmed bool
	list      string
	count     int
}

func testAppWorldPages() []*testAppWorldPage {
	return []*testAppWorldPage{
		{name: "Approvals", part: "approvals", fill: "five requests of two other devices of the person's and this one: a mail, two DNS records, a calendar event and " +
			"this computer's own, which the app can't answer; the phone denies the mail after a minute",
			method: sidecar.DaemonMethodApprovalsAppRequests, list: "items", count: 5},
		{name: "Support", part: "support", fill: "two conversations, one of 2 messages and one of 400", method: urMethodSupportPage, params: testAppWorldSupportScope, list: "items", count: 2},
		{name: "Support, sending", empty: "the service's gate is off and there is no fake of it outside its own tests"},
		{name: "Bot, Sessions", fill: fmt.Sprintf("four sessions, one of %d entries or --session-entries", testAppWorldLongSessionCount)},
		{name: "Bot, running agents", part: "agents", fill: "one whose answer streams and one that waits for an answer to its question",
			method: sidecar.DaemonMethodAgentsList, list: "agents", count: 2},
		{name: "Bot, a private input", empty: "ur asks for one in its own dialog; no method of the daemon hands it to an app"},
		{name: "Burner", part: "burner", fill: "four logins, one with a one-time code", method: urMethodMailVaultList, confirmed: true, list: "entries", count: 4},
		{name: "Burner, Mail", empty: "mail is switched on through api, whose fake has no mail routes"},
		{name: "Storage", fill: "this device's cache and the network's limits, hosted", method: sidecar.DaemonMethodStorageStatus},
		{name: "Storage, a move under way", empty: "a sidecar's own engine can't merge or rename, which a move needs, so it would stand still"},
		{name: "Storage, a paired device that is offline", empty: "ur says of a paired device that it is paired, never that it is offline"},
		{name: "Team", fill: "three members and a device that waits", method: sidecar.DaemonMethodDevicesList},
		{name: "Settings, Disclosures", fill: fmt.Sprintf("%d texts, none agreed to yet; so automatic approval asks for its own first", len(computetest.FakePolicyDisclosureIds)),
			method: sidecar.DaemonMethodComputeDisclosureList, list: "disclosures", count: len(computetest.FakePolicyDisclosureIds)},
		{name: "Team, names", empty: "names come from api, whose fake serves none"},
	}
}

func printTestAppWorldPages(out io.Writer) {
	for _, page := range testAppWorldPages() {
		if page.fill != "" {
			fmt.Fprintf(out, "filled  %s: %s\n", page.name, page.fill)
		} else {
			fmt.Fprintf(out, "empty   %s: %s\n", page.name, page.empty)
		}
	}
}

// The parts fill makes, in its order.
var testAppWorldParts = []string{"approvals", "support", "sessions", "agents", "burner", "team"}

// Fills the member's network. Every row is made by the code that makes a real one.
func (self *testAppWorld) fill() {
	self.t.Helper()
	network := self.networks[0]
	member := network.Owner().MemberId
	keys, err := urDaemonGkmClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	repoIds := map[protocol.RepoKind]sidecar.Id{}
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX} {
		repoId, err := self.engines.CreateRepo(self.ctx, &enginenet.CreateRepoArgs{
			Sidecar: self.running, Gkm: keys, Kind: kind, OwnerMemberId: &member,
		})
		if err != nil {
			self.t.Fatal(err)
		}
		repoIds[kind] = repoId
	}
	record, err := self.running.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	vaultId := repoIds[protocol.RepoKind_REPO_KIND_VAULT]
	desktop, phone := self.memberDevice("desktop", vaultId), self.memberDevice("phone", vaultId)
	fills := map[string]func(){
		"approvals": func() { self.fillApprovals(desktop, phone) },
		"support":   self.fillSupport, "sessions": self.fillSessions, "agents": self.fillAgents, "burner": self.fillBurner, "team": self.fillTeam,
	}
	for _, part := range testAppWorldParts {
		if !slices.Contains(self.options.leftOut(), part) {
			fills[part]()
		}
	}
	if err := record.Flush(self.ctx); err != nil {
		self.t.Fatal(err)
	}
}

// Another device of the person's own, admitted, following, and ready to write in their vault.
func (self *testAppWorld) memberDevice(name string, vaultId sidecar.Id) *sidecar.Sidecar {
	self.t.Helper()
	network := self.networks[0]
	instance := self.otherInstance(name)
	running, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
	self.standing(running, network)
	self.standing(self.running, network)
	testDaemonGkmRepoReader(self.t, self.testUrFollowWorld, self.running, running, vaultId)
	record, err := running.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	return running
}

// An instance of its own on the world's Net, as another computer has.
func (self *testAppWorld) otherInstance(name string) *sidecartest.TestInstance {
	self.t.Helper()
	instance, err := self.net.StartInstance(name, &sidecartest.TestInstanceArgs{
		Settings: testAppWorldSettings,
		Start: func(running *sidecar.Sidecar) error {
			if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
				return errors.New("no follower started")
			}
			return nil
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(instance.Close)
	return instance
}

// Files five requests: four of the desktop's, which this device may answer, and one of its own, which only its own
// presence key could. The phone denies the first after a while.
func (self *testAppWorld) fillApprovals(desktop *sidecar.Sidecar, phone *sidecar.Sidecar) {
	self.t.Helper()
	mail, err := sidecar.NewMailTemplateAction("me", []string{"ana@example.com", "bo@example.net"})
	if err != nil {
		self.t.Fatal(err)
	}
	first := self.fileRequest(desktop, mail)
	for _, fields := range []*protocol.CanonicalAction{
		{Kind: uint32(sidecar.SidecarActionDnsSet), DnsName: "www", DnsType: "A", DnsValue: "192.0.2.10", DnsTtl: 300},
		{Kind: uint32(sidecar.SidecarActionDnsDelete), DnsName: "old", DnsType: "TXT", DnsValue: "unused", DnsTtl: 300},
		{Kind: uint32(sidecar.SidecarActionAliasCreate), Alias: "shop"},
	} {
		action, err := sidecar.NewCanonicalAction(fields)
		if err != nil {
			self.t.Fatalf("kind %d: %v", fields.GetKind(), err)
		}
		self.fileRequest(desktop, action)
	}
	own, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionDnsSet), DnsName: "mail", DnsType: "MX", DnsValue: "10 mail.example.com", DnsTtl: 300,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.fileRequest(self.running, own)
	record, err := desktop.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := record.Flush(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	approver, err := phone.ApprovalApprover()
	if err != nil {
		self.t.Fatal(err)
	}
	self.elsewhere = func() {
		err := approver.Decide(self.ctx, first, &sidecar.SidecarRequestDecision{Decision: sidecar.SidecarDecisionDeny}, sidecar.SidecarActConfirmed, nil)
		if err != nil {
			fmt.Printf("the phone's answer: %v\n", err)
		}
	}
}

// One request of requester's for its member, good for two days, in its vault. Answers its id.
func (self *testAppWorld) fileRequest(requester *sidecar.Sidecar, action *sidecar.StoredCanonicalAction) sidecar.Id {
	self.t.Helper()
	approvalId := sidecar.NewId()
	actionId, payload := action.ActionId(approvalId), action.PayloadSha256()
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payload[:],
		Risk: uint32(sidecar.SidecarRiskNormal), RequesterSidecarId: requester.Identity().SidecarId.Bytes(),
		Approvers: [][]byte{self.networks[0].Owner().MemberId.Bytes()}, Version: 1,
		NotAfterMillis: self.net.Clock().Now().Add(48 * time.Hour).UnixMilli(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	request, err := sidecar.ParseStoredApprovalRequest(stored)
	if err != nil {
		self.t.Fatal(err)
	}
	record, err := requester.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := record.Approvals().FileRequest(request); err != nil {
		self.t.Fatal(err)
	}
	return approvalId
}

// Two conversations as an earlier run left them in the support component's store.
func (self *testAppWorld) fillSupport() {
	self.t.Helper()
	now := self.net.Clock().Now()
	conversation := func(entry string, status string, count int, last time.Time) map[string]any {
		messages := []map[string]any{}
		for i := range count {
			message := map[string]any{"seq": i + 1, "text": testAppWorldSentence(i), "ms": last.Add(time.Duration(i+1-count) * time.Hour).UnixMilli()}
			if i%2 == 1 {
				message["reply"] = true
			} else {
				message["tier"] = "human"
			}
			messages = append(messages, message)
		}
		return map[string]any{
			"entry": entry, "status": status, "first_ms": last.Add(time.Duration(1-count) * time.Hour).UnixMilli(),
			"updated_ms": last.UnixMilli(), "messages": messages,
		}
	}
	state, err := json.Marshal(map[string]any{
		"member_id": self.networks[0].Owner().MemberId, "sends": []any{},
		"items": []any{
			conversation("100171", "answered", 2, now.Add(-3*24*time.Hour)),
			conversation("100172", "answered", 400, now.Add(-20*time.Minute)),
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	store, err := self.running.LocalStore().Directory("support", "support")
	if err != nil {
		self.t.Fatal(err)
	}
	writer, err := store.Create("state.json")
	if err != nil {
		self.t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(state); err != nil {
		self.t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		self.t.Fatal(err)
	}
}

// Four sessions: today's long one, yesterday's, one of last week and an old one.
func (self *testAppWorld) fillSessions() {
	self.t.Helper()
	journal, err := self.running.SessionJournal()
	if err != nil {
		self.t.Fatal(err)
	}
	now := self.net.Clock().Now()
	for _, session := range []struct {
		count int
		ago   time.Duration
	}{{6, 60 * 24 * time.Hour}, {14, 5 * 24 * time.Hour}, {40, 26 * time.Hour}, {self.options.sessionEntries, time.Hour}} {
		run := &sidecar.SessionRun{RunId: sidecar.NewId()}
		last := now.Add(-session.ago)
		for from := 0; from < session.count; from += testAppWorldJournalBatch {
			nodes := []*sidecar.SessionNode{}
			for i := from; i < min(from+testAppWorldJournalBatch, session.count); i++ {
				nodes = append(nodes, testAppWorldMessage(i, last.Add(time.Duration(i-session.count)*time.Second)))
			}
			if _, err := journal.Journal(self.ctx, run, nodes...); err != nil {
				self.t.Fatal(err)
			}
		}
	}
}

// A session's message i at its time: the person's and the agent's by turns.
func testAppWorldMessage(i int, at time.Time) *sidecar.SessionNode {
	key, parentKey, role := fmt.Sprintf("%08x", i+1), "", "user"
	if 0 < i {
		parentKey = fmt.Sprintf("%08x", i)
	}
	if i%2 == 1 {
		role = "assistant"
	}
	item := map[string]any{
		"type": "message", "id": key, "parentId": nil, "timestamp": at.UTC().Format("2006-01-02T15:04:05.000Z"),
		"message": map[string]any{
			"role": role, "timestamp": at.UnixMilli(), "content": []map[string]any{{"type": "text", "text": testAppWorldSentence(i)}},
		},
	}
	if parentKey != "" {
		item["parentId"] = parentKey
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		panic(err)
	}
	return &sidecar.SessionNode{Key: key, ParentKey: parentKey, Type: sidecar.SessionNodeMessage, Item: encoded}
}

// The same words for the same i at every start, from one line to a few.
func testAppWorldSentence(i int) string {
	sentences := []string{
		"Can you look at the build on the second branch?", "It fails in one test, the one that reads the time zone file.",
		"Please fix the test and leave the code alone.", "Done: the test now brings its own file.",
		"What is left before the release?", "Two notes in the change log, and the pictures of the new page.",
	}
	return fmt.Sprintf("%d. %s", i+1, strings.Join(sentences[i%len(sentences):min(len(sentences), i%len(sentences)+1+i%3)], " "))
}

// Four logins in the member's vault.
func (self *testAppWorld) fillBurner() {
	self.t.Helper()
	mail, err := self.running.Mail()
	if err != nil {
		self.t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	mail.Bind(&sidecar.MailBinding{Evs: evs, Engine: self.running.ConfigFollower().AclEngine()})
	for i, title := range []string{"example.org", "shop.example.com", "forum.example.net", "bank.example"} {
		entry := &protocol.VaultEntry{Title: title, Urls: []string{"https://" + title}, Username: fmt.Sprintf("me%d@example.com", i+1), Password: "not-a-real-password"}
		if i == 3 {
			entry.Totp = &protocol.VaultTotp{
				Secret: []byte("12345678901234567890"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30,
			}
		}
		if _, err := mail.PutVaultEntry(self.ctx, entry); err != nil {
			self.t.Fatal(err)
		}
	}
}

// Two more members, each with a device, and one's further device that waits to be admitted.
func (self *testAppWorld) fillTeam() {
	self.t.Helper()
	network := self.networks[0]
	network.ConsentedMember("ana")
	bo, _ := network.ConsentedMember("bo")
	waiting, err := self.otherInstance("waiting").AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	self.standing(self.running, network)
	if _, err := self.running.OpenDeviceAdmission(self.ctx, waiting.Identity().SidecarId, bo); err != nil {
		self.t.Fatal(err)
	}
	// evs answers a writer that knows of the new members that it is to come back, until it knows of them too
	if err := self.engines.Sync(self.ctx, network.NetworkId()); err != nil {
		self.t.Fatal(err)
	}
}

// Support's page is read in a scope that the daemon opens for this device and person.
func testAppWorldSupportScope(world *testAppWorld, client *sidecar.DaemonClient) (any, error) {
	identity := world.running.Identity()
	network := identity.NetworkId.String()
	var reading urSupportReadingScopeReply
	err := client.Call(world.ctx, urMethodSupportReading, &urSupportParams{
		Network: network, SidecarId: identity.SidecarId.String(), Generation: identity.Generation, MemberId: world.networks[0].Owner().MemberId,
	}, false, &reading)
	return &urSupportParams{Network: network, ReadingScope: reading.ReadingScope}, err
}

// Asks each filled page's method at the socket, as an app does.
func (self *testAppWorld) checkPages(socketPath string) {
	self.t.Helper()
	if self.options.state != testAppWorldFilled {
		return
	}
	client, err := sidecar.DialDaemon(self.ctx, socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		self.t.Fatal(err)
	}
	defer client.Close()
	failures := []error{}
	for _, page := range testAppWorldPages() {
		if page.method == "" || slices.Contains(self.options.leftOut(), page.part) {
			continue
		}
		params, err := any(map[string]any{}), error(nil)
		if page.params != nil {
			params, err = page.params(self, client)
		}
		reply := map[string]any{}
		if err == nil {
			err = client.Call(self.ctx, page.method, params, page.confirmed, &reply)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s, %s: %w", page.name, page.method, err))
			continue
		}
		if rows, _ := reply[page.list].([]any); len(rows) < page.count {
			failures = append(failures, fmt.Errorf("%s, %s: %d rows of %s, want %d", page.name, page.method, len(rows), page.list, page.count))
		}
	}
	if err := errors.Join(failures...); err != nil {
		self.t.Fatal(err)
	}
}

func testAppWorldSettings() *sidecar.SidecarSettings {
	settings := testUrSupportScopeSettings(sidecar.DefaultSidecarSettings())
	settings.Gkm.LateDeliverJitter = time.Nanosecond
	return testUrHostedDaemonSettings(settings)
}

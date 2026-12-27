package mcpenclave

// The MCP enclave's parts on fakes (DESIGN-MCP.md AGENT-7 to AGENT-10,
// AGENT-16, AGENT-17, AGENT-27 step 3): FakeTeeEvidence's role is a set of
// incarnations whose evidence checks, the Genesis a fake that makes a code,
// the audit in memory, the Harness and the grants scripted. No provider,
// key or payment is touched.

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type fakeGenesis struct {
	makes int
}

// A Genesis whose network bootstrap is a fake that wins, so the recovery code is the root's real one.
func (self *fakeGenesis) Make(ctx context.Context, incarnation string) (*Birth, error) {
	self.makes += 1
	genesis := &RootGenesis{Bootstrap: func(ctx context.Context, incarnation string, recovery *sidecar.RecoveryKeys) (*sidecar.ConfigBootstrapResult, error) {
		return &sidecar.ConfigBootstrapResult{Won: true, GenesisChain: sha256.Sum256([]byte("synthetic genesis " + incarnation))}, nil
	}}
	return genesis.Make(ctx, incarnation)
}

type fakeEvidence struct {
	good map[string]bool
}

func (self *fakeEvidence) Check(ctx context.Context, incarnation string) error {
	if !self.good[incarnation] {
		return errors.New("forged measurement")
	}
	return nil
}

type memAudit struct {
	lock    sync.Mutex
	entries []*AuditEntry
	// what the next append of a kind, and the next read of one, fail with
	appendErrs map[string]error
	readErrs   map[string]error
	// runs once, as the next append starts
	beforeAppend func()
}

func (self *memAudit) Append(ctx context.Context, entry *AuditEntry) error {
	if before := self.beforeAppend; before != nil {
		self.beforeAppend = nil
		before()
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.appendErrs[entry.Kind]; err != nil {
		delete(self.appendErrs, entry.Kind)
		return err
	}
	self.entries = append(self.entries, entry)
	return nil
}

func (self *memAudit) Entries(ctx context.Context, kind string) ([]*AuditEntry, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.readErrs[kind]; err != nil {
		delete(self.readErrs, kind)
		return nil, err
	}
	out := []*AuditEntry{}
	for _, entry := range self.entries {
		if entry.Kind == kind {
			out = append(out, entry)
		}
	}
	return out, nil
}

func newTestAuthority() (*Authority, *fakeGenesis, *fakeEvidence, *memAudit) {
	genesis := &fakeGenesis{}
	evidence := &fakeEvidence{good: map[string]bool{"inc-1": true, "inc-2": true, "inc-3": true}}
	audit := &memAudit{}
	return NewAgentOnlyAuthority(genesis, evidence, audit, func() time.Time { return time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC) }), genesis, evidence, audit
}

var testAgentSession = &Session{NetworkId: "net-1", Subject: "agent-account", ClientId: "urn_agent_key"}

// AGENT-7: the birth in the enclave; the recovery code once, never over the
// plain front.
func TestBirthInTheEnclave(t *testing.T) {
	authority, genesis, _, audit := newTestAuthority()
	fronted := *testAgentSession
	fronted.Fronted = true
	if _, err := authority.Birth(context.Background(), &fronted, "inc-1"); !errors.Is(err, ErrFronted) {
		t.Fatalf("a birth over the plain front: %v", err)
	}
	birth, err := authority.Birth(context.Background(), testAgentSession, "inc-1")
	if err != nil || len(strings.Fields(birth.RecoveryCode)) != 12 || len(birth.RecoveryKeySha256) != sha256.Size || len(birth.BoundKeys) != 5 {
		t.Fatalf("birth %+v, %v", birth, err)
	}
	if _, err := authority.Birth(context.Background(), testAgentSession, "inc-1"); !errors.Is(err, ErrAlreadyBorn) {
		t.Fatalf("a second birth: %v", err)
	}
	if genesis.makes != 1 {
		t.Fatalf("genesis made %d times", genesis.makes)
	}
	if !authority.HoldsAuthority("inc-1") || authority.HoldsAuthority("inc-2") {
		t.Fatal("the born incarnation alone holds the account's authority")
	}
	for _, entry := range audit.entries {
		if strings.Contains(entry.Detail+entry.Subject, birth.RecoveryCode) {
			t.Fatal("the audit holds the recovery code")
		}
	}
}

// AGENT-8: no idle stop, make before break, recovery by code with no veto
// window while alone, and with a second device the window.
func TestRestartsWithNoOtherDevice(t *testing.T) {
	authority, _, evidence, _ := newTestAuthority()
	birth, err := authority.Birth(context.Background(), testAgentSession, "inc-1")
	if err != nil {
		t.Fatal(err)
	}
	if authority.MayIdleStop() {
		t.Fatal("an agent-only network's enclave idle-stopped")
	}
	evidence.good["forged"] = false
	if err := authority.Replace(context.Background(), "inc-1", "forged"); !errors.Is(err, ErrEvidence) {
		t.Fatalf("a successor with forged evidence: %v", err)
	}
	if err := authority.Replace(context.Background(), "inc-1", "inc-2"); err != nil {
		t.Fatal(err)
	}
	if !authority.HoldsAuthority("inc-2") || authority.HoldsAuthority("inc-1") {
		t.Fatal("make before break did not move the authority")
	}

	authority.Lost()
	if authority.HoldsAuthority("inc-2") {
		t.Fatal("a lost incarnation keeps the authority")
	}
	if _, err := authority.Recover(context.Background(), testAgentSession, "inc-3", "wrong"); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("a wrong code: %v", err)
	}
	fronted := *testAgentSession
	fronted.Fronted = true
	if _, err := authority.Recover(context.Background(), &fronted, "inc-3", birth.RecoveryCode); !errors.Is(err, ErrFronted) {
		t.Fatalf("a code over the plain front: %v", err)
	}
	recovery, err := authority.Recover(context.Background(), testAgentSession, "inc-3", birth.RecoveryCode)
	if err != nil || !recovery.Admitted || !recovery.VetoUntil.IsZero() {
		t.Fatalf("recovery alone: %+v, %v", recovery, err)
	}
	if !authority.HoldsAuthority("inc-3") {
		t.Fatal("the recovered incarnation holds no authority")
	}

	// with a person's device, the same recovery waits out the window
	if _, err := authority.PersonAttaches(context.Background(), "phone", "inc-3"); err != nil {
		t.Fatal(err)
	}
	authority.Lost()
	recovery, err = authority.Recover(context.Background(), testAgentSession, "inc-1", birth.RecoveryCode)
	if err != nil || recovery.Admitted || recovery.VetoUntil.Sub(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)) != DefaultAuthoritySettings().RecoveryVetoWindow {
		t.Fatalf("recovery with a device: %+v, %v", recovery, err)
	}
	if !authority.MayIdleStop() {
		t.Fatal("with a person the keeper may idle-stop it")
	}
}

type fakeTexts struct{}

func (fakeTexts) Disclosure(ctx context.Context, id string) (*DisclosureText, error) {
	return &DisclosureText{Id: id, Version: 2, Text: "the whole text of " + id}, nil
}

// AGENT-10: the agent's acknowledgments and answers, each in the audit.
func TestDisclosuresAndApprovalsInAnAgentOnlyNetwork(t *testing.T) {
	authority, _, _, audit := newTestAuthority()
	authority.Birth(context.Background(), testAgentSession, "inc-1")
	acks := &AgentAcks{Authority: authority, Disclosures: fakeTexts{}, Audit: audit, Now: authority.Now}

	read, err := acks.DisclosureAck(context.Background(), testAgentSession, "search:parallel", 0, "")
	if err != nil || read.Answer != AckAnswerText || read.Text == "" {
		t.Fatalf("reading: %+v, %v", read, err)
	}
	if entries, _ := audit.Entries(context.Background(), AuditDisclosureAck); len(entries) != 0 {
		t.Fatal("reading acknowledged")
	}
	if _, err := acks.DisclosureAck(context.Background(), testAgentSession, "search:parallel", 1, read.TextSha256); !errors.Is(err, ErrStaleDisclosure) {
		t.Fatalf("an old version: %v", err)
	}
	acknowledged, err := acks.DisclosureAck(context.Background(), testAgentSession, "search:parallel", read.Version, read.TextSha256)
	if err != nil || acknowledged.Answer != AckAnswerAcknowledged {
		t.Fatalf("acknowledging: %+v, %v", acknowledged, err)
	}

	tool := &UrTool{Tiers: testTiers{}, Runner: &fakeRunner{}, Approvals: acks}
	pending, err := tool.Call(context.Background(), testAgentSession, "ur mail send --to a@example.com hello")
	if err != nil || pending.Answer != UrAnswerApprovalPending || pending.ApprovalId == "" {
		t.Fatalf("mail send: %+v, %v", pending, err)
	}
	other := &Session{NetworkId: "net-1", Subject: "someone", ClientId: "other"}
	if _, err := acks.ApprovalAnswer(context.Background(), other, pending.ApprovalId, true); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("another session answered: %v", err)
	}
	answer, err := acks.ApprovalAnswer(context.Background(), testAgentSession, pending.ApprovalId, true)
	if err != nil || answer != AckAnswerAllowed {
		t.Fatalf("answer %q, %v", answer, err)
	}
	if err := acks.Consume(pending.ApprovalId, "mail_send", []string{"--to", "a@example.com", "changed"}); !errors.Is(err, ErrChangedAction) {
		t.Fatalf("a changed message ran: %v", err)
	}
	if err := acks.Consume(pending.ApprovalId, "mail_send", []string{"--to", "a@example.com", "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := acks.Consume(pending.ApprovalId, "mail_send", []string{"--to", "a@example.com", "hello"}); !errors.Is(err, ErrNoApproval) {
		t.Fatal("an answer ran twice")
	}
	if entries, _ := audit.Entries(context.Background(), AuditApprovalAnswer); len(entries) != 1 {
		t.Fatalf("%d answers in the audit", len(entries))
	}
}

// AGENT-9: a person attaches, verifying the evidence first, and takes back
// what the agent acknowledged and answered.
func TestAPersonAttaches(t *testing.T) {
	authority, _, evidence, audit := newTestAuthority()
	authority.Birth(context.Background(), testAgentSession, "inc-1")
	acks := &AgentAcks{Authority: authority, Disclosures: fakeTexts{}, Audit: audit, Now: authority.Now}
	read, _ := acks.DisclosureAck(context.Background(), testAgentSession, "enclave:cathedral", 0, "")
	acks.DisclosureAck(context.Background(), testAgentSession, "enclave:cathedral", read.Version, read.TextSha256)

	evidence.good["inc-forged"] = false
	if _, err := authority.PersonAttaches(context.Background(), "phone", "inc-forged"); !errors.Is(err, ErrEvidence) || !authority.AgentOnly() {
		t.Fatalf("forged evidence: %v, agent-only %v", err, authority.AgentOnly())
	}
	attachment, err := authority.PersonAttaches(context.Background(), "phone", "inc-1")
	if err != nil || authority.AgentOnly() || len(attachment.Acknowledged) != 1 {
		t.Fatalf("attaching: %+v, %v", attachment, err)
	}
	if authority.HoldsAuthority("inc-1") {
		t.Fatal("the enclave kept the account's authority")
	}
	if signers := authority.ConfigSigners(); len(signers) != 1 || signers[0] != "phone" {
		t.Fatalf("config signers %v", signers)
	}
	if _, err := acks.DisclosureAck(context.Background(), testAgentSession, "search:parallel", 0, ""); !errors.Is(err, ErrNotAgentOnly) {
		t.Fatal("the agent still acknowledges with a person attached")
	}
	if err := authority.AgentRemovesPerson("phone"); !errors.Is(err, ErrPersonRole) {
		t.Fatal("the agent removed the person")
	}
	if err := authority.PersonRemovesAgentOwner(); err != nil || authority.AgentIsOwner() {
		t.Fatal("the person could not remove the agent's Owner role")
	}
}

var errTestAudit = errors.New("the vault is offline")

// An answer the audit did not take allows nothing, and the agent answers again.
func TestAnAnswerHoldsOnceItIsAudited(t *testing.T) {
	authority, _, _, audit := newTestAuthority()
	if _, err := authority.Birth(context.Background(), testAgentSession, "inc-1"); err != nil {
		t.Fatal(err)
	}
	acks := &AgentAcks{Authority: authority, Disclosures: fakeTexts{}, Audit: audit, Now: authority.Now}
	args := []string{"--to", "a@example.com", "hello"}
	id, err := acks.Request(context.Background(), testAgentSession, "mail_send", args)
	if err != nil {
		t.Fatal(err)
	}
	audit.appendErrs = map[string]error{AuditApprovalAnswer: errTestAudit}
	if _, err := acks.ApprovalAnswer(context.Background(), testAgentSession, id, true); !errors.Is(err, errTestAudit) {
		t.Fatalf("an answer the audit did not take: %v", err)
	}
	if err := acks.Consume(id, "mail_send", args); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("the action ran under an answer the audit lacks: %v", err)
	}
	if answer, err := acks.ApprovalAnswer(context.Background(), testAgentSession, id, true); err != nil || answer != AckAnswerAllowed {
		t.Fatalf("answering again: %q, %v", answer, err)
	}
	if entries, _ := audit.Entries(context.Background(), AuditApprovalAnswer); len(entries) != 1 {
		t.Fatalf("%d answers in the audit", len(entries))
	}
	if err := acks.Consume(id, "mail_send", args); err != nil {
		t.Fatal(err)
	}
}

// A person who attaches while an acknowledgment or an answer is on its way
// into the audit is handed a list without it, so it doesn't hold.
func TestNothingHoldsPastAPersonAttaching(t *testing.T) {
	for _, allows := range []bool{false, true} {
		authority, _, _, audit := newTestAuthority()
		if _, err := authority.Birth(context.Background(), testAgentSession, "inc-1"); err != nil {
			t.Fatal(err)
		}
		acks := &AgentAcks{Authority: authority, Disclosures: fakeTexts{}, Audit: audit, Now: authority.Now}
		args := []string{"--to", "a@example.com", "hello"}
		id, err := acks.Request(context.Background(), testAgentSession, "mail_send", args)
		if err != nil {
			t.Fatal(err)
		}
		read, err := acks.DisclosureAck(context.Background(), testAgentSession, "enclave:cathedral", 0, "")
		if err != nil {
			t.Fatal(err)
		}
		audit.beforeAppend = func() {
			attachment, err := authority.PersonAttaches(context.Background(), "phone", "inc-1")
			if err != nil || len(attachment.Acknowledged) != 0 || len(attachment.Answered) != 0 {
				t.Errorf("attaching: %+v, %v", attachment, err)
			}
		}
		if allows {
			_, err = acks.ApprovalAnswer(context.Background(), testAgentSession, id, true)
		} else {
			_, err = acks.DisclosureAck(context.Background(), testAgentSession, "enclave:cathedral", read.Version, read.TextSha256)
		}
		if !errors.Is(err, ErrNotAgentOnly) {
			t.Errorf("it held though the person was not handed it: %v", err)
		}
		if err := acks.Consume(id, "mail_send", args); !errors.Is(err, ErrNoApproval) {
			t.Errorf("the action ran under an answer the person was not handed: %v", err)
		}
	}
}

// A person attaches only with the agent's acknowledgments and answers read
// and the attachment audited: until then the network stays the agent's, and
// the device tries again.
func TestAttachingNeedsTheAudit(t *testing.T) {
	authority, _, _, audit := newTestAuthority()
	if _, err := authority.Birth(context.Background(), testAgentSession, "inc-1"); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{AuditDisclosureAck, AuditApprovalAnswer} {
		if err := audit.Append(context.Background(), &AuditEntry{Kind: kind, Subject: kind}); err != nil {
			t.Fatal(err)
		}
	}
	for _, failure := range []struct {
		appendErrs map[string]error
		readErrs   map[string]error
	}{
		{readErrs: map[string]error{AuditDisclosureAck: errTestAudit}},
		{readErrs: map[string]error{AuditApprovalAnswer: errTestAudit}},
		{appendErrs: map[string]error{AuditPersonAttached: errTestAudit}},
	} {
		audit.appendErrs, audit.readErrs = failure.appendErrs, failure.readErrs
		if _, err := authority.PersonAttaches(context.Background(), "phone", "inc-1"); !errors.Is(err, errTestAudit) || !authority.AgentOnly() {
			t.Fatalf("attaching with the audit away: %v, agent-only %v", err, authority.AgentOnly())
		}
	}
	attachment, err := authority.PersonAttaches(context.Background(), "phone", "inc-1")
	if err != nil || authority.AgentOnly() || len(attachment.Acknowledged) != 1 || len(attachment.Answered) != 1 {
		t.Fatalf("attaching again: %+v, %v", attachment, err)
	}
}

// An audit entry that fails is reported: beside a birth, whose code is shown
// once, and a recovery, which both stand, and in place of a replacement.
func TestAuthorityReportsAFailedAudit(t *testing.T) {
	authority, _, _, audit := newTestAuthority()
	audit.appendErrs = map[string]error{AuditBirth: errTestAudit, AuditReplacement: errTestAudit, AuditRecovery: errTestAudit}
	birth, err := authority.Birth(context.Background(), testAgentSession, "inc-1")
	if !errors.Is(err, errTestAudit) || birth == nil || birth.RecoveryCode == "" || !authority.HoldsAuthority("inc-1") {
		t.Fatalf("a birth the audit lacks: %+v, %v", birth, err)
	}
	if err := authority.Replace(context.Background(), "inc-1", "inc-2"); !errors.Is(err, errTestAudit) || !authority.HoldsAuthority("inc-1") {
		t.Fatalf("a replacement the audit lacks: %v", err)
	}
	authority.Lost()
	recovery, err := authority.Recover(context.Background(), testAgentSession, "inc-3", birth.RecoveryCode)
	if !errors.Is(err, errTestAudit) || recovery == nil || !recovery.Admitted || !authority.HoldsAuthority("inc-3") {
		t.Fatalf("a recovery the audit lacks: %+v, %v", recovery, err)
	}
}

type testTiers struct{}

func (testTiers) Tier(tool string) (Tier, bool) {
	switch tool {
	case "evs_list", "evs_read", "mail_list":
		return TierRead, true
	case "evs_write":
		return TierWrite, true
	case "mail_send", "tls_publish":
		return TierOutward, true
	}
	return "", false
}

type fakeRunner struct {
	runs []string
}

func (self *fakeRunner) Run(ctx context.Context, session *Session, tool string, args []string) (string, error) {
	self.runs = append(self.runs, tool)
	return "output of " + tool, nil
}

// AGENT-16: the ur tool runs ur at its tool's tier, never a shell.
func TestUrToolRunsUrAtItsToolsTier(t *testing.T) {
	cases := map[string]string{
		"ur evs ls":                  "evs_list",
		"ur evs read notes/a.md":     "evs_read",
		"ur mail send --to x hello":  "mail_send",
		"ur mail alias create x":     "mail_alias_create",
		"ur harness run --on x task": "harness_run",
	}
	for command, want := range cases {
		if tool, _, err := MapUrCommand(command); err != nil || tool != want {
			t.Fatalf("%q: %q, %v", command, tool, err)
		}
	}
	for _, command := range []string{"ur shell", "ur evs ls; rm -rf /", "bash -c ls", "ur evs ls | sh", "ur $(id)", "ur ssh host", "ls"} {
		if _, _, err := MapUrCommand(command); err == nil {
			t.Fatalf("%q was taken", command)
		}
	}
	runner := &fakeRunner{}
	tool := &UrTool{Tiers: testTiers{}, Runner: runner, Approvals: denyGate{}}
	result, err := tool.Call(context.Background(), testAgentSession, "ur evs ls")
	if err != nil || result.Answer != UrAnswerOk || !result.Untrusted || result.Tier != TierRead {
		t.Fatalf("evs ls: %+v, %v", result, err)
	}
	result, err = tool.Call(context.Background(), testAgentSession, "ur mail send --to x hello")
	if err != nil || result.Answer != UrAnswerApprovalPending {
		t.Fatalf("mail send: %+v, %v", result, err)
	}
	result, _ = tool.Call(context.Background(), testAgentSession, "sh -c 'ur evs ls'")
	if result.Answer != UrAnswerRefused {
		t.Fatal("a shell was taken")
	}
	if len(runner.runs) != 1 {
		t.Fatalf("ran %v", runner.runs)
	}
}

type denyGate struct{}

func (denyGate) Request(ctx context.Context, session *Session, tool string, args []string) (string, error) {
	return "pending-" + tool, nil
}

type fakeGrants struct {
	grants map[string]*ModelGrant
}

func (self *fakeGrants) Resolve(ctx context.Context, model string) (*ModelGrant, error) {
	if grant, ok := self.grants[model]; ok {
		return grant, nil
	}
	return nil, errors.New("no grant names it")
}

type fakeHarness struct {
	runs    []*RunSpec
	steers  []string
	stopped []string
}

func (self *fakeHarness) Start(ctx context.Context, run *RunSpec) (string, error) {
	self.runs = append(self.runs, run)
	return "run-" + run.Model.Model, nil
}

func (self *fakeHarness) Wait(ctx context.Context, runId string) (*RunProgress, error) {
	return &RunProgress{State: "waiting", Progress: []string{"read the task"}, ApprovalId: "a1", ApprovalWaitAt: "the asking session", Result: "partial"}, nil
}

func (self *fakeHarness) Steer(ctx context.Context, runId string, message string) error {
	self.steers = append(self.steers, message)
	return nil
}

func (self *fakeHarness) Stop(ctx context.Context, runId string) error {
	self.stopped = append(self.stopped, runId)
	return nil
}

// AGENT-17: a harness hands a task to the enclave's Harness on a granted
// model server; the asker is named, progress and approvals come back,
// untrusted; an expired grant, the asker's own model and too deep a nesting
// are refused before the run starts.
func TestHandOffToTheEnclavesHarness(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	authority, _, _, _ := newTestAuthority()
	authority.Birth(context.Background(), testAgentSession, "inc-1")
	harness := &fakeHarness{}
	handoff := &HarnessHandoff{
		Harness: harness,
		Grants: &fakeGrants{grants: map[string]*ModelGrant{
			"box/llama":    {Model: "box/llama", Kind: ModelKindModelServer, GrantId: "g1", Expires: now.Add(time.Hour)},
			"box/expired":  {Model: "box/expired", Kind: ModelKindModelServer, GrantId: "g2", Expires: now.Add(-time.Hour)},
			"dana/claude":  {Model: "dana/claude", Kind: ModelKindTeamHarness, GrantId: "g3", Expires: now.Add(time.Hour), Owner: "dana", LoginKind: "consumer subscription"},
			"tee/frontier": {Model: "tee/frontier", Kind: "tee"},
		}},
		Agents: authority,
		Now:    func() time.Time { return now },
	}
	asker := &Asker{Session: testAgentSession, Harness: "claude", OfferedModels: []string{"laptop/opus"}}

	runId, err := handoff.Run(context.Background(), asker, &HarnessRunArgs{Task: "summarize", Model: "box/llama", On: "enclave"})
	if err != nil || runId == "" {
		t.Fatalf("run: %q, %v", runId, err)
	}
	run := harness.runs[0]
	if !run.Tainted || run.Asker.Harness != "claude" || run.Asker.Session.ClientId != "urn_agent_key" || !run.ApprovalsToSession || run.Depth != 1 {
		t.Fatalf("run spec %+v", run)
	}
	progress, err := handoff.Wait(context.Background(), runId)
	if err != nil || !progress.Untrusted || progress.ApprovalId == "" {
		t.Fatalf("wait: %+v, %v", progress, err)
	}
	handoff.Steer(context.Background(), runId, "shorter")
	handoff.Stop(context.Background(), runId)
	if len(harness.steers) != 1 || len(harness.stopped) != 1 {
		t.Fatal("steer and stop did not reach the Harness")
	}
	if _, err := handoff.Run(context.Background(), asker, &HarnessRunArgs{Task: "t", Model: "dana/claude", On: "enclave"}); err != nil {
		t.Fatalf("a Team member's granted harness model: %v", err)
	}

	refusals := []struct {
		args  *HarnessRunArgs
		asker *Asker
		want  string
	}{
		{&HarnessRunArgs{Model: "box/expired", On: "enclave"}, asker, "expired"},
		{&HarnessRunArgs{Model: "laptop/opus", On: "enclave"}, asker, "asking session offers"},
		{&HarnessRunArgs{Model: "box/ungranted", On: "enclave"}, asker, "can't use"},
		{&HarnessRunArgs{Model: "tee/frontier", On: "enclave"}, asker, "not tee"},
		{&HarnessRunArgs{Model: "box/llama", On: "enclave"}, &Asker{Session: testAgentSession, Depth: 2}, "SubagentDepthMax"},
		{&HarnessRunArgs{Model: "box/llama", On: "enclave", Harness: "claude"}, asker, "implies harness"},
	}
	for _, refusal := range refusals {
		if _, err := handoff.Run(context.Background(), refusal.asker, refusal.args); err == nil || !strings.Contains(err.Error(), refusal.want) {
			t.Fatalf("%+v: %v, want %q", refusal.args, err, refusal.want)
		}
	}
	if len(harness.runs) != 2 {
		t.Fatalf("a refused run started: %d runs", len(harness.runs))
	}
}

type fakeVerifier struct {
	claims map[string]*TokenClaims
}

func (self *fakeVerifier) Verify(ctx context.Context, token string) (*TokenClaims, error) {
	if claims, ok := self.claims[token]; ok {
		return claims, nil
	}
	return nil, errors.New("bad signature")
}

type staticEvidence struct{}

func (staticEvidence) Evidence(ctx context.Context) ([]byte, error) {
	return []byte(`{"measurement":"test","tls_key":"bound"}`), nil
}

// AGENT-27 step 3: the endpoint takes only tokens bound to its own address
// and network; it serves its metadata and evidence openly and marks a
// fronted session.
func TestEndpointTakesOnlyItsOwnAudience(t *testing.T) {
	future := time.Now().Add(time.Hour)
	verifier := &fakeVerifier{claims: map[string]*TokenClaims{
		"good":          {NetworkId: "net-1", Subject: "s", ClientId: "c", Audience: []string{"https://mcp.netx.ur.example"}, Expiry: future},
		"hosted":        {NetworkId: "net-1", Audience: []string{"https://mcp.bringyour.test"}, Expiry: future},
		"other-network": {NetworkId: "net-2", Audience: []string{"https://mcp.netx.ur.example"}, Expiry: future},
		"other-enclave": {NetworkId: "net-1", Audience: []string{"https://mcp.nety.ur.example"}, Expiry: future},
		"expired":       {NetworkId: "net-1", Audience: []string{"https://mcp.netx.ur.example"}, Expiry: time.Now().Add(-time.Minute)},
	}}
	var seen []*Session
	endpoint := NewEndpoint(&EndpointConfig{
		NetworkId:           "net-1",
		Resource:            "https://mcp.netx.ur.example",
		AuthorizationServer: "https://auth.bringyour.test",
		Scopes:              []string{"mcp:read", "mcp:enclave"},
		Verifier:            verifier,
		Evidence:            staticEvidence{},
		Now:                 time.Now,
		Mcp: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			session, _ := SessionFromContext(r.Context())
			seen = append(seen, session)
			io.WriteString(w, "ok")
		}),
	})
	server := httptest.NewServer(endpoint)
	defer server.Close()
	post := func(token string, fronted bool) int {
		request, _ := http.NewRequest(http.MethodPost, server.URL+McpPath, strings.NewReader("{}"))
		request.Header.Set("Authorization", "Bearer "+token)
		if fronted {
			request.Header.Set(PlainFrontHeader, "plain")
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode == http.StatusUnauthorized && !strings.Contains(response.Header.Get("WWW-Authenticate"), "https://mcp.netx.ur.example/.well-known/oauth-protected-resource") {
			t.Fatal("the challenge names no resource metadata")
		}
		return response.StatusCode
	}
	for _, token := range []string{"hosted", "other-network", "other-enclave", "expired", "forged"} {
		if status := post(token, false); status != http.StatusUnauthorized {
			t.Fatalf("%s: status %d", token, status)
		}
	}
	if status := post("good", false); status != http.StatusOK || seen[0].Fronted {
		t.Fatalf("good: %d", status)
	}
	if status := post("good", true); status != http.StatusOK || !seen[1].Fronted {
		t.Fatal("a fronted session was not marked")
	}
	for _, path := range []string{ResourceMetadataPath, AttestationPath} {
		response, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("%s: %d", path, response.StatusCode)
		}
		if path == ResourceMetadataPath && !strings.Contains(string(body), `"resource":"https://mcp.netx.ur.example"`) {
			t.Fatalf("metadata %s", body)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon target that keeps which network each call named, after a word for the call, and answers each so that its
// command runs to its end.
type testUrNamedTarget struct {
	testUrDaemonTarget
	namedLock sync.Mutex
	calls     []string

	networkId    sidecar.Id
	entryId      sidecar.Id
	proposalId   []byte
	delegationId []byte
	// whether a login offers to bind the member's recovery code
	offersBind bool
}

func (self *testUrNamedTarget) named(call string, network string) {
	self.namedLock.Lock()
	defer self.namedLock.Unlock()
	self.calls = append(self.calls, call+" "+network)
}

// The calls since the last take.
func (self *testUrNamedTarget) take() []string {
	self.namedLock.Lock()
	defer self.namedLock.Unlock()
	calls := self.calls
	self.calls = nil
	return calls
}

func (self *testUrNamedTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	self.named("network", network)
	return &urAdminNetworkReply{NetworkId: &self.networkId, Name: network}, nil
}

func (self *testUrNamedTarget) pendingApprovals(network string) ([]*sidecar.SidecarApprovalItem, error) {
	self.named("approvals", network)
	return nil, nil
}

func (self *testUrNamedTarget) decideApproval(ctx context.Context, network string, approvalId sidecar.Id, decision string) error {
	return errors.New("no decision in this test")
}

func (self *testUrNamedTarget) approvalRevokePlan(network string, approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error) {
	return nil, errors.New("no revocation in this test")
}

func (self *testUrNamedTarget) planMemberRevoke(ctx context.Context, network string, memberId sidecar.Id) (*sidecar.MemberRevokePlan, error) {
	self.named("member plan", network)
	return &sidecar.MemberRevokePlan{MemberId: memberId, Signatures: 2}, nil
}

func (self *testUrNamedTarget) signMemberRevoke(ctx context.Context, network string, memberId sidecar.Id, loseInboxes bool) (*sidecar.MemberRevocation, error) {
	self.named("member act", network)
	return &sidecar.MemberRevocation{ProposalId: self.proposalId}, nil
}

func (self *testUrNamedTarget) issueMemberInvite(network string, issue *sidecar.MemberInviteIssue) (string, error) {
	self.named("member link", network)
	return issue.Bearer + "#synthetic-fragment", nil
}

func (self *testUrNamedTarget) planMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole) (*sidecar.MemberRolePlan, error) {
	self.named("role plan", network)
	return &sidecar.MemberRolePlan{MemberId: memberId, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, NewRole: role, Signatures: 2}, nil
}

func (self *testUrNamedTarget) changeMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole, loseInboxes bool) (*sidecar.MemberRoleChange, error) {
	self.named("role act", network)
	return &sidecar.MemberRoleChange{ProposalId: self.proposalId}, nil
}

func (self *testUrNamedTarget) memberProposals(ctx context.Context, network string) ([]*sidecar.MemberProposal, error) {
	return nil, errors.New("no proposals in this test")
}

func (self *testUrNamedTarget) cosignMemberProposal(ctx context.Context, network string, proposalId []byte, effect string) (*sidecar.MemberCosign, error) {
	return nil, errors.New("no cosign in this test")
}

func (self *testUrNamedTarget) resolveAgent(network string, nameOrId string) (sidecar.Id, error) {
	self.named("agent", network)
	return sidecar.ParseId(nameOrId)
}

func (self *testUrNamedTarget) planAgentAct(network string, agentId sidecar.Id, act sidecar.AgentAct, compromise bool, sinceN uint64) (*sidecar.AgentRevokePlan, error) {
	self.named("agent plan", network)
	return &sidecar.AgentRevokePlan{Act: act, AgentId: agentId}, nil
}

func (self *testUrNamedTarget) signAgentAct(ctx context.Context, network string, agentId sidecar.Id, act sidecar.AgentAct, compromise bool, sinceN uint64) error {
	self.named("agent act", network)
	return nil
}

func (self *testUrNamedTarget) delegationStates(network string) ([]*sidecar.DelegationState, error) {
	self.named("delegations", network)
	return []*sidecar.DelegationState{{DelegationId: self.delegationId, At: 7}}, nil
}

func (self *testUrNamedTarget) revokeDelegation(ctx context.Context, network string, delegationId []byte, leaked bool, sinceN uint64, since time.Time) error {
	self.named("delegation revoke", network)
	return nil
}

func (self *testUrNamedTarget) versioningRules(network string) (*protocol.VersioningRules, bool, error) {
	self.named("versioning", network)
	return &protocol.VersioningRules{}, true, nil
}

func (self *testUrNamedTarget) carriedConfigRecords(ctx context.Context, network string) ([]*sidecar.ConfigCarriedRecord, error) {
	self.named("versioning carried", network)
	return nil, nil
}

func (self *testUrNamedTarget) saveVersioningRules(ctx context.Context, network string, rules *protocol.VersioningRules) error {
	self.named("versioning save", network)
	return nil
}

func (self *testUrNamedTarget) fileNewTeamRecord(ctx context.Context, network string) (sidecar.Id, error) {
	self.named("team record", network)
	return self.entryId, nil
}

func (self *testUrNamedTarget) fileNewTeamDirectory(ctx context.Context, network string) (sidecar.Id, error) {
	self.named("team directory", network)
	return self.entryId, nil
}

func (self *testUrNamedTarget) recoveryAnchor(network string) (sidecar.Id, []byte, error) {
	self.named("recovery anchor", network)
	return self.networkId, bytes.Repeat([]byte{0x5a}, 32), nil
}

func (self *testUrNamedTarget) islandRecoveryBindOffer(network string) (bool, error) {
	self.named("recovery offer", network)
	return self.offersBind, nil
}

func (self *testUrNamedTarget) bindRecovery(ctx context.Context, network string, binding *sidecar.RecoveryBinding, compromise bool) (*sidecar.RecoveryRotation, error) {
	self.named("recovery bind", network)
	return &sidecar.RecoveryRotation{KeySha256: sidecar.RecoveryKeySha256(binding.SigningPublicKey), ProposalId: self.proposalId}, nil
}

func (self *testUrNamedTarget) rotateRepo(ctx context.Context, network string, repoId sidecar.Id) (uint64, sidecar.GkmCause, error) {
	self.named("keys rotate", network)
	return 2, sidecar.GkmCauseRequest, nil
}

func (self *testUrNamedTarget) presenceKeys(network string) ([]*sidecar.SidecarPresenceKey, bool, error) {
	self.named("presence keys", network)
	return nil, true, nil
}

func (self *testUrNamedTarget) addPresenceKey(ctx context.Context, network string) (*sidecar.SidecarPresenceKey, error) {
	self.named("presence key add", network)
	return &sidecar.SidecarPresenceKey{KeyId: []byte{0xaa}, Alg: bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256}, nil
}

func (self *testUrNamedTarget) removeKey(ctx context.Context, network string, keyId []byte) error {
	self.named("key remove", network)
	return nil
}

func (self *testUrNamedTarget) sshKeys(network string) ([]*sidecar.SidecarSshKey, error) {
	self.named("ssh keys", network)
	return nil, nil
}

func (self *testUrNamedTarget) addSshKey(ctx context.Context, network string, publicKeyFile []byte) (*sidecar.SidecarSshKey, error) {
	self.named("ssh key add", network)
	return &sidecar.SidecarSshKey{KeyId: []byte{0xbb}}, nil
}

func (self *testUrNamedTarget) aclPolicyDocument(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error) {
	self.named("acl show", network)
	return &sidecar.AclPolicyDocument{Source: "{}", Saved: true, ConfigVersion: 3}, nil
}

func (self *testUrNamedTarget) testAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte) (*sidecar.AclPolicyTestReport, error) {
	self.named("acl test", network)
	return &sidecar.AclPolicyTestReport{TestCount: 1, CheckCount: 1}, nil
}

func (self *testUrNamedTarget) planAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, members map[string]sidecar.Id) (*sidecar.AclSavePlan, error) {
	self.named("acl plan", network)
	return &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{TestCount: 1, CheckCount: 1}, Preview: &sidecar.AclSavePreview{}, Digest: [32]byte{7}}, nil
}

func (self *testUrNamedTarget) saveAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, digest [32]byte, members map[string]sidecar.Id) (*bridge.AuthPin, error) {
	self.named("acl save", network)
	return &bridge.AuthPin{Version: 42}, nil
}

func (self *testUrNamedTarget) aclLog(hello *sidecar.DaemonHello, network string) ([]sidecar.AclLogEntry, error) {
	self.named("acl log", network)
	return nil, nil
}

func (self *testUrNamedTarget) recordCost(ctx context.Context, params *urRecordCostParams) (*urRecordCostReply, error) {
	self.named("cost", params.Network)
	return &urRecordCostReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordLogOn(ctx context.Context, params *urRecordLogOnParams, confirmed bool) error {
	self.named("log on", params.Network)
	return nil
}

func (self *testUrNamedTarget) recordLogOff(ctx context.Context, network string, log string, confirmed bool) error {
	self.named("log off", network)
	return nil
}

func (self *testUrNamedTarget) recordLogCheckpoint(ctx context.Context, network string, log string) (*urRecordLogCheckpointReply, error) {
	self.named("log checkpoint", network)
	return &urRecordLogCheckpointReply{}, nil
}

func (self *testUrNamedTarget) recordLogStatus(ctx context.Context, network string, log string) (*urRecordLogStatusReply, error) {
	self.named("log status", network)
	return &urRecordLogStatusReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordExport(ctx context.Context, params *urRecordExportParams, pid int, confirmed bool) (*urRecordExportReply, error) {
	self.named("export", params.Network)
	return &urRecordExportReply{}, nil
}

func (self *testUrNamedTarget) recordExportFollow(ctx context.Context, params *urRecordExportParams, pid int, confirmed bool) (*urRecordExportFollowReply, error) {
	self.named("export follow", params.Network)
	return &urRecordExportFollowReply{JobId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordErasePlan(ctx context.Context, params *urRecordEraseParams, pid int) (*urRecordEraseReply, error) {
	self.named("erase plan", params.Network)
	return &urRecordEraseReply{LogId: self.entryId, Items: []*urRecordEraseItem{{EntryId: self.entryId}}}, nil
}

func (self *testUrNamedTarget) recordErase(ctx context.Context, params *urRecordEraseParams, pid int, confirmed bool) (*urRecordEraseReply, error) {
	self.named("erase", params.Network)
	return &urRecordEraseReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordDisclosePlan(ctx context.Context, params *urRecordDiscloseParams, pid int) (*urRecordDisclosedReply, error) {
	self.named("disclose plan", params.Network)
	return &urRecordDisclosedReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordDisclose(ctx context.Context, params *urRecordDiscloseParams, pid int, confirmed bool) (*urRecordDisclosedReply, error) {
	self.named("disclose", params.Network)
	return &urRecordDisclosedReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordOpen(ctx context.Context, params *urRecordOpenParams, pid int, confirmed bool) (*urRecordDisclosedReply, error) {
	self.named("open", params.Network)
	return &urRecordDisclosedReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordModelSet(ctx context.Context, params *urRecordModelParams, pid int, confirmed bool) (*urRecordModelReply, error) {
	self.named("model set", params.Network)
	return &urRecordModelReply{}, nil
}

func (self *testUrNamedTarget) recordModelShow(ctx context.Context, network string, port uint32) (*urRecordModelReply, error) {
	self.named("model show", network)
	return &urRecordModelReply{}, nil
}

// A statement that waits for a vault, which the command then asks for.
func (self *testUrNamedTarget) recordAttest(ctx context.Context, params *urRecordAttestParams, pid int, confirmed bool) (*urRecordAttestReply, error) {
	self.named("attest", params.Network)
	return &urRecordAttestReply{Entries: []*urRecordAttestEntry{{Spooled: true}}}, nil
}

func (self *testUrNamedTarget) fileRecordVault(ctx context.Context, network string) error {
	self.named("vault", network)
	return nil
}

func (self *testUrNamedTarget) awaitRecordVault(ctx context.Context, network string, timeout time.Duration) {
}

func (self *testUrNamedTarget) recordVaultWants(network string) (bool, error) {
	return false, nil
}

func (self *testUrNamedTarget) recordRetentionShow(ctx context.Context, params *urRecordRetentionParams) (*urRecordRetentionReply, error) {
	self.named("retention", params.Network)
	return &urRecordRetentionReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordRetentionPlan(ctx context.Context, params *urRecordRetentionParams, pid int) (*urRecordRetentionReply, error) {
	self.named("retention plan", params.Network)
	return &urRecordRetentionReply{LogId: self.entryId}, nil
}

func (self *testUrNamedTarget) recordRetentionSet(ctx context.Context, params *urRecordRetentionParams, pid int, confirmed bool) (*urRecordRetentionReply, error) {
	self.named("retention set", params.Network)
	return &urRecordRetentionReply{LogId: self.entryId, EntryId: &self.entryId}, nil
}

// Every command on the team's people, a member's keys and recovery code, the access policy and the record takes
// --network, and each of its calls names that network to the daemon, the one that shows for whom a proposal waits among
// them; without the option each names none, which a daemon that hosts one network answers and one that hosts several
// refuses (TestEveryNamedActIsRefusedUnnamedAmongSeveral). An invite and a removal, whose other half is the api's, ask
// which network that is first, and every later call names it by its id.
func TestCommandsNameTheNetworkOfTheirOption(t *testing.T) {
	installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		if command.Path == "/network/member-invite" {
			return `{"invite_id":"i-1","invite_bearer":"synthetic-bearer","expire_time":"2026-12-31T09:00:00Z"}`
		}
		return `{}`
	})
	target := &testUrNamedTarget{
		networkId: sidecar.NewId(), entryId: sidecar.NewId(), proposalId: bytes.Repeat([]byte{0xab}, 32), delegationId: bytes.Repeat([]byte{0x0d}, 32),
	}
	cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	policy := testUrAclPolicyFile(t, testUrAclPolicy)
	sshLine, _ := testUrSshEd25519Line(t, "named")
	sshFile := testUrAclPolicyFile(t, sshLine)
	words, _, _ := testRecoveryBindCode(t)
	id, delegationId := sidecar.NewId().String(), strings.Repeat("0d", 32)
	for _, network := range []string{"alpha", ""} {
		// the files a run writes, which none replaces
		directory := t.TempDir()
		for _, one := range []struct {
			line string
			// what the person types, a yes when nil
			typed []string
			want  []string
			// whether it asks which network the option names, and then names that one's id
			byId bool
		}{
			{line: "admin members invite person@example.com", want: []string{"member link"}, byId: true},
			{line: "admin members remove " + id, want: []string{"member plan", "member act", "approvals"}, byId: true},
			{line: "admin members role " + id + " admin", want: []string{"role plan", "role act", "approvals"}},
			{line: "admin agents suspend " + id, want: []string{"agent", "agent plan", "agent", "agent act"}},
			{line: "admin delegations", want: []string{"delegations"}},
			{line: "admin delegations revoke " + delegationId, want: []string{"delegations", "delegation revoke"}},
			{line: "admin versioning", want: []string{"versioning", "versioning carried"}},
			{line: `admin versioning --rules={"rules":[]}`, want: []string{"versioning save"}},
			{line: "admin record new", want: []string{"team record"}},
			{line: "admin directory new", want: []string{"team directory"}},
			{line: "keychain recovery-rotate", want: []string{"recovery anchor", "recovery offer", "recovery bind", "approvals"}},
			{line: "keychain recovery-bind", typed: []string{words}, want: []string{"recovery anchor", "recovery offer", "recovery bind", "approvals"}},
			{line: "keys rotate " + id, want: []string{"keys rotate"}},
			{line: "keys add-presence", want: []string{"presence key add"}},
			{line: "keys add-ssh " + sshFile, want: []string{"ssh key add"}},
			{line: "keys rm abcd", want: []string{"key remove"}},
			{line: "keys ls", want: []string{"presence keys", "ssh keys"}},
			{line: "acl show", want: []string{"acl show"}},
			{line: "acl test " + policy, want: []string{"acl test"}},
			{line: "acl push " + policy, want: []string{"acl plan", "acl save"}},
			{line: "acl log", want: []string{"acl log"}},
			{line: "record cost", want: []string{"cost"}},
			{line: "record log on --log=team", want: []string{"log on"}},
			{line: "record log off --log=team", want: []string{"log off"}},
			{line: "record log checkpoint", want: []string{"log checkpoint"}},
			{line: "record log status", want: []string{"log status"}},
			{line: "record export --log=team", want: []string{"export"}},
			{line: "record export --log=team --follow --out=" + filepath.Join(directory, "follow"), want: []string{"export follow"}},
			{line: "record erase --log=team --entry=" + id, want: []string{"erase plan", "erase"}},
			{line: "record disclose --log=team --entry=" + id + " --out=" + filepath.Join(directory, "packet"), want: []string{"disclose plan", "disclose"}},
			{line: "record open --entry=" + id + " --out=" + filepath.Join(directory, "opened"), want: []string{"open"}},
			{line: "record model set --port=8000", want: []string{"model set"}},
			{line: "record model show", want: []string{"model show"}},
			{line: "record attest --statement=reviewed --commit=" + strings.Repeat("1", 40), want: []string{"attest", "vault"}},
			{line: "record retention show", want: []string{"retention"}},
			{line: "record retention set --log=team --class=capture --keep=400", want: []string{"retention plan", "retention set"}},
		} {
			typed := one.typed
			if typed == nil {
				typed = []string{"yes"}
			}
			cli.openTty = func() (urTty, error) { return &testTty{lines: slices.Clone(typed)}, nil }
			args := append([]string{"ur"}, strings.Split(one.line, " ")...)
			if network != "" {
				args = append(args, "--network="+network)
			}
			stdout.Reset()
			stderr.Reset()
			code := cli.main(t.Context(), args)
			calls := target.take()
			if code != urExitOk {
				t.Errorf("%s: exit %d: %s%s", strings.Join(args, " "), code, stdout, stderr)
			}
			want, called := []string{}, network
			if one.byId {
				want, called = append(want, "network "+network), target.networkId.String()
			}
			for _, call := range one.want {
				want = append(want, call+" "+called)
			}
			if !slices.Equal(calls, want) {
				t.Errorf("%s reached %q, want %q", strings.Join(args, " "), calls, want)
			}
		}
	}
}

// A daemon over target whose newest sign-in was to networkId.
func startTestUrSignedInDaemon(t *testing.T, target urDaemonTarget, networkId sidecar.Id) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		noStores := func() []sidecar.SidecarHostCredentialStore { return nil }
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, noStores); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodLoginAdmission, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
			return &urLoginAdmissionReply{NetworkId: networkId, Admitted: true}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
}

// What ur login offers once the device is in, the member's recovery code and a presence key, acts on the network it has
// just signed in to: a daemon that hosts another one too refuses a call that names none, and the offer was not made.
func TestLoginOffersActOnTheNetworkSignedInTo(t *testing.T) {
	target := &testUrNamedTarget{networkId: sidecar.NewId(), proposalId: bytes.Repeat([]byte{0xab}, 32), offersBind: true}
	daemon := startTestUrSignedInDaemon(t, target, target.networkId)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.login = func(context.Context, *urCli, string) (string, func(), error) {
		return "ur-authkey-synthetic", func() {}, nil
	}
	words, _, _ := testRecoveryBindCode(t)
	tty := &testTty{lines: []string{"yes", words, "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	code := cli.main(t.Context(), []string{"ur", "login"})
	want := []string{}
	for _, call := range []string{"recovery anchor", "recovery offer", "recovery bind", "approvals", "presence keys", "ssh keys", "presence key add"} {
		want = append(want, call+" "+target.networkId.String())
	}
	if calls := target.take(); code != urExitOk || !slices.Equal(calls, want) {
		t.Errorf("ur login: exit %d after %q, want %q: %s%s", code, calls, want, stdout, stderr)
	}
}

// A daemon target of several networks that a member recovers on by code.
type testUrNamedRecoverTarget struct {
	testUrNamedTarget
}

func (self *testUrNamedRecoverTarget) recoverWithCode(ctx context.Context, network string, words []byte) (*sidecar.SidecarRecovery, error) {
	self.named("recover", network)
	return &sidecar.SidecarRecovery{Phase: sidecar.SidecarRecoveryAnchored, OfferRotate: true}, nil
}

// ur login --recover hands the code to the network --network names or, once it has signed the device in, to that one, and
// the new code it then offers is set there too: a daemon that hosts another network as well refuses a call that names none.
func TestLoginRecoverActsOnOneNetwork(t *testing.T) {
	for _, one := range []struct {
		name    string
		state   sidecar.SidecarState
		options []string
		// the network each call names, the one signed in to when empty
		network string
	}{
		{name: "the network named", state: sidecar.SidecarStateOnline, options: []string{"--network=alpha"}, network: "alpha"},
		{name: "the network just signed in to", state: sidecar.SidecarStateUnenrolled},
	} {
		target := &testUrNamedRecoverTarget{testUrNamedTarget: testUrNamedTarget{
			testUrDaemonTarget: testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: one.state}},
			networkId:          sidecar.NewId(), proposalId: bytes.Repeat([]byte{0xab}, 32),
		}}
		cli, stdout, stderr := newTestUrCli(startTestUrSignedInDaemon(t, target, target.networkId).socketPath)
		cli.login = func(context.Context, *urCli, string) (string, func(), error) {
			return "ur-authkey-synthetic", func() {}, nil
		}
		tty := &testTty{lines: []string{testUrRecoveryWords(t), "yes", "yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), append([]string{"ur", "login", "--recover"}, one.options...))
		network := one.network
		if network == "" {
			network = target.networkId.String()
		}
		want := []string{}
		for _, call := range []string{"recover", "recovery anchor", "recovery offer", "recovery bind", "approvals"} {
			want = append(want, call+" "+network)
		}
		if calls := target.take(); code != urExitOk || !slices.Equal(calls, want) {
			t.Errorf("%s: exit %d after %q, want %q: %s%s", one.name, code, calls, want, stdout, stderr)
		}
	}
}

// The daemon's own target over two networks: every call the commands make on one is refused, when it names none, with
// the networks to choose from, and so is one that names a network the daemon does not host.
func TestEveryNamedActIsRefusedUnnamedAmongSeveral(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	target := &urDaemonNetwork{daemon: daemon}
	hosted := []string{}
	for range 2 {
		networkId := sidecar.NewId()
		// it holds nothing a daemon's close could close
		defer daemon.RemoveSidecar(networkId)
		if err := daemon.AddSidecar(networkId, &sidecar.Sidecar{}); err != nil {
			t.Fatal(err)
		}
		hosted = append(hosted, networkId.String())
	}
	ctx, id, followed := t.Context(), sidecar.NewId(), filepath.Join(t.TempDir(), "follow")
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}
	for name, act := range map[string]func(network string) error{
		"agent": func(network string) error { _, err := target.resolveAgent(network, "a"); return err },
		"agent plan": func(network string) error {
			_, err := target.planAgentAct(network, id, sidecar.AgentActRevoke, false, 0)
			return err
		},
		"agent act": func(network string) error {
			return target.signAgentAct(ctx, network, id, sidecar.AgentActRevoke, false, 0)
		},
		"delegations":        func(network string) error { _, err := target.delegationStates(network); return err },
		"versioning":         func(network string) error { _, _, err := target.versioningRules(network); return err },
		"versioning carried": func(network string) error { _, err := target.carriedConfigRecords(ctx, network); return err },
		"versioning save": func(network string) error {
			return target.saveVersioningRules(ctx, network, &protocol.VersioningRules{})
		},
		"team record":     func(network string) error { _, err := target.fileNewTeamRecord(ctx, network); return err },
		"team directory":  func(network string) error { _, err := target.fileNewTeamDirectory(ctx, network); return err },
		"recovery anchor": func(network string) error { _, _, err := target.recoveryAnchor(network); return err },
		"recovery code":   func(network string) error { _, err := target.recoverWithCode(ctx, network, nil); return err },
		"recovery offer":  func(network string) error { _, err := target.islandRecoveryBindOffer(network); return err },
		"recovery bind": func(network string) error {
			_, err := target.bindRecovery(ctx, network, &sidecar.RecoveryBinding{}, false)
			return err
		},
		"keys rotate":      func(network string) error { _, _, err := target.rotateRepo(ctx, network, id); return err },
		"presence keys":    func(network string) error { _, _, err := target.presenceKeys(network); return err },
		"presence key add": func(network string) error { _, err := target.addPresenceKey(ctx, network); return err },
		"key remove":       func(network string) error { return target.removeKey(ctx, network, []byte{1}) },
		"ssh keys":         func(network string) error { _, err := target.sshKeys(network); return err },
		"ssh key add":      func(network string) error { _, err := target.addSshKey(ctx, network, nil); return err },
		"acl log":          func(network string) error { _, err := target.aclLog(hello, network); return err },
		"cost": func(network string) error {
			_, err := target.recordCost(ctx, &urRecordCostParams{Network: network})
			return err
		},
		"log on": func(network string) error {
			return target.recordLogOn(ctx, &urRecordLogOnParams{Network: network, Log: "team"}, true)
		},
		"log off":        func(network string) error { return target.recordLogOff(ctx, network, "team", true) },
		"log checkpoint": func(network string) error { _, err := target.recordLogCheckpoint(ctx, network, ""); return err },
		"log status":     func(network string) error { _, err := target.recordLogStatus(ctx, network, ""); return err },
		"export": func(network string) error {
			_, err := target.recordExport(ctx, &urRecordExportParams{Network: network}, 0, false)
			return err
		},
		"export follow": func(network string) error {
			_, err := target.recordExportFollow(ctx, &urRecordExportParams{Network: network, Path: followed}, 0, true)
			return err
		},
		"erase plan": func(network string) error {
			_, err := target.recordErasePlan(ctx, &urRecordEraseParams{Network: network}, 0)
			return err
		},
		"erase": func(network string) error {
			_, err := target.recordErase(ctx, &urRecordEraseParams{Network: network}, 0, true)
			return err
		},
		"disclose plan": func(network string) error {
			_, err := target.recordDisclosePlan(ctx, &urRecordDiscloseParams{Network: network}, 0)
			return err
		},
		"disclose": func(network string) error {
			_, err := target.recordDisclose(ctx, &urRecordDiscloseParams{Network: network}, 0, true)
			return err
		},
		"open": func(network string) error {
			_, err := target.recordOpen(ctx, &urRecordOpenParams{Network: network}, 0, true)
			return err
		},
		"model set": func(network string) error {
			_, err := target.recordModelSet(ctx, &urRecordModelParams{Network: network}, 0, true)
			return err
		},
		"model show": func(network string) error { _, err := target.recordModelShow(ctx, network, 0); return err },
		"attest": func(network string) error {
			_, err := target.recordAttest(ctx, &urRecordAttestParams{Network: network}, 0, true)
			return err
		},
		"retention": func(network string) error {
			_, err := target.recordRetentionShow(ctx, &urRecordRetentionParams{Network: network})
			return err
		},
		"retention plan": func(network string) error {
			_, err := target.recordRetentionPlan(ctx, &urRecordRetentionParams{Network: network, Class: "capture"}, 0)
			return err
		},
		"retention set": func(network string) error {
			_, err := target.recordRetentionSet(ctx, &urRecordRetentionParams{Network: network, Class: "capture"}, 0, true)
			return err
		},
	} {
		for network, reason := range map[string]string{"": "ambiguous", sidecar.NewId().String(): "unknown"} {
			var refusal *sidecar.DaemonNetworkError
			if err := act(network); !errors.As(err, &refusal) || refusal.Reason != reason || len(refusal.Networks) != len(hosted) {
				t.Errorf("%s of network %q among %q: %v, want it refused as %s", name, network, hosted, err, reason)
			}
		}
	}
}

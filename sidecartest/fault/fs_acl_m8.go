// ACL-M8-01's schedules (§22.8's FS-19 and FS-85 at M8-out; §18.8's quick burner and lease, §18.7's wake pushes and
// D-SDK-28's directory notices, §16.11's notify row; D-ACL-19, §8.6's ceiling, owner decision 126, I-15, WK4): the code
// is earlier tasks', and these land the rows' last parts at the milestone that ships their last mechanism. Both run on
// the admission world with ACL's own compile, as fs_acl.go's do, so every reader standing, each new device and gate at
// a base and the writer's follower gives each answer, and the world fails a step the moment one stands elsewhere than
// the reference. FS-85's is in fs_acl_m8_wakes.go.
//
// Registered, on T2 and on T3, where server's sidecart3 runs every T3 registration (TestT3Rows):
//
//   - FS-19's quick-burner: an untagged ephemeral sidecar of a personal network's Owner, enrolled as §18.8 enrolls a
//     quick burner: the key origin's client on the Net's api (sidecartest.TestHttpPage), ephemeral with a lease and the
//     close capability its mint returns once, strict_exp and admin_refused, bound under an identity key of its own, and
//     admitted by the Owner's consented laptop by that sidecar_id and key. Before any share it holds §8.6's ceiling
//     alone: the config's read by a wrap and its member's vault's and mailbox's deposits. Another ephemeral's EvsShare
//     of the mailbox is refused at api and every reader; the laptop's opens exactly the mailbox at once, a read and a
//     deposit, its key by a wrap and never a leaf, the exchange issuing the mailbox's r and nothing else new, and
//     nothing else readable. The share's end is a shrink each way it ends: the laptop's RepoRevoke drops the read and
//     shrinks the mailbox's key holders at its position; a new share's expires ends it at its own time with no entry
//     and no device online; and a third ends with the page's close beacon, which reaps its client at once, api's tick
//     then reaping its admission (§7.10), so the mailbox's and the config's key holders shrink there and the vault's do
//     not, a deposit holding no key. The lease's own reap, 30-36 min after the last poll, is FS-37's.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs19QuickBurnerCase = Register("FS-19", "quick-burner", []Tier{TierT2, TierT3}, Fs19QuickBurner)

// What ACL-M8-01's schedules take: §11.15's bound, and the lives FS-19's burner and shares take.
type AclM8Settings struct {
	// The bound a leasing approver's phone's wake meets from its notice's commit: §11.15's p99 for a commit's hint to an
	// online subscriber, 2 s, which §11.10's leases are held to. On T2's fake clock a wake comes at its commit, so the
	// bound proves delivery, never time. Positive.
	HintWithin time.Duration
	// How long the run's ephemeral admissions last, the quick burner's among them: past the run.
	BurnerLife time.Duration
	// The first share's expires: past the run, so its revocation ends it.
	ShareLife time.Duration
	// The second share's expires, which the clock passes: short of §18.8's reap, 30 min after the burner's last poll,
	// so its lease stands meanwhile without another poll.
	ExpiringShareLife time.Duration
	// How far past the second share's expires the clock moves, within the same 30 min. Positive.
	ExpiryMargin time.Duration
}

func DefaultAclM8Settings() *AclM8Settings {
	return &AclM8Settings{
		HintWithin:        2 * time.Second,
		BurnerLife:        24 * time.Hour,
		ShareLife:         time.Hour,
		ExpiringShareLife: 10 * time.Minute,
		ExpiryMargin:      time.Minute,
	}
}

// What FS-19's quick-burner run makes and its steps read.
type fs19M8World struct {
	*fsTeamWorld
	settings *AclM8Settings
	// the quick burner's page: its ephemeral client, lease and close capability on the Net's api
	page *sidecartest.TestHttpPage
	// the page's sidecar, which the laptop admits
	burner sidecar.Id
	// another ephemeral sidecar of the Owner's, whose share is refused
	other *sidecartest.AdmissionDevice

	// the config and a repo of each kind besides
	notesId, recordId, vaultId, mailboxId, secretId, configId sidecar.Id
}

// FS-19's quick-burner run, the row's M8 case; see the file header.
func Fs19QuickBurner(net *Net) *Schedule {
	return Fs19QuickBurnerWith(nil)(net)
}

// FS-19's quick-burner run on settings, nil for the defaults.
func Fs19QuickBurnerWith(settings *AclM8Settings) Builder {
	return func(net *Net) *Schedule {
		if settings == nil {
			settings = DefaultAclM8Settings()
		}
		world := &fs19M8World{fsTeamWorld: newFsTeamWorld(), settings: settings}
		return fsTeamSchedule("FS-19 quick-burner", world.fsTeamWorld,
			aclSetup(world.fsTeamWorld, world.setup),
			world.burnerStep(world.enroll),
			fsTeamDo("laptop", world.fsTeamWorld, world.share),
			fsTeamDo("laptop", world.fsTeamWorld, world.revoke),
			fsTeamDo("laptop", world.fsTeamWorld, world.shareExpiring),
			fsTeamDo("clock", world.fsTeamWorld, world.expire),
			fsTeamDo("laptop", world.fsTeamWorld, world.shareUntilTheEnd),
			world.burnerStep(world.unload),
		)
	}
}

// A step of the burner's own, given both the Net, whose api holds its page's client, and the admission world.
func (self *fs19M8World) burnerStep(body func(ctx context.Context, net *Net, admission *sidecartest.AdmissionNet) error) *Step {
	world := self
	return &Step{Actor: "burner", Action: func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			if world.net == nil {
				return errors.New("the quick burner's network was not set up")
			}
			return body(ctx, net, world.net)
		})
	}}
}

// The network: no policy, so the implicit document; the Owner's laptop, the writer and its member's one consented
// device; a repo of each kind the burner must not read and the Owner's vault and mailbox; and another ephemeral of the
// Owner's, which the laptop admits for the burner's life.
func (self *fs19M8World) setup(net *sidecartest.AdmissionNet) error {
	owner := net.Owner()
	self.configId = net.ConfigRepoId()
	self.notesId = aclCreateRepo(net, owner, "notes", protocol.RepoKind_REPO_KIND_GENERAL)
	self.recordId = aclCreateRepo(net, owner, "record", protocol.RepoKind_REPO_KIND_RECORD)
	self.vaultId = aclCreateRepo(net, owner, "vault", protocol.RepoKind_REPO_KIND_VAULT)
	self.mailboxId = aclCreateRepo(net, owner, "mailbox", protocol.RepoKind_REPO_KIND_MAILBOX)
	self.secretId = aclCreateRepo(net, owner, "secret", protocol.RepoKind_REPO_KIND_SECRET)
	self.other = net.Device("other burner", owner.MemberId)
	net.MustLand(net.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.Admission(self.other, nil, true, net.Clock().Now().Add(self.settings.BurnerLife).UnixMilli(), 0)))
	net.Fold(true)
	return nil
}

// The quick burner's enrollment (§18.8's identity, admission and lease rows): its client minted on the Net's api,
// ephemeral with a lease and the close capability, its Worker's first poll answered at once, and its sidecar admitted
// by the laptop, untagged under the Owner and ephemeral. It then holds the ceiling alone.
func (self *fs19M8World) enroll(ctx context.Context, net *Net, admission *sidecartest.AdmissionNet) error {
	page, err := net.AddHttpPage("quick burner", &sidecartest.TestHttpPageSettings{NetworkId: admission.NetworkId(), Ephemeral: true})
	if err != nil {
		return err
	}
	self.page, self.burner = page, page.SidecarId()
	api, err := net.Api()
	if err != nil {
		return err
	}
	if _, leased := api.LeaseSeenTime(page.ClientId()); !leased || page.CloseCapability() == "" {
		return errors.New("the quick burner's client is not an ephemeral one: no lease or no close capability")
	}
	response, status, err := page.Poll(ctx)
	if err != nil || status != http.StatusOK || response.GetReset_() == nil {
		return fmt.Errorf("the quick burner's first poll: %d %v", status, err)
	}
	owner := admission.Owner()
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header:            admission.Header(),
		NetworkId:         admission.NetworkId().Bytes(),
		SidecarId:         page.SidecarId().Bytes(),
		IdentityPublicKey: page.IdentityPublicKey(),
		IdentityAlg:       "mldsa65-ed25519",
		MemberId:          owner.MemberId.Bytes(),
		Ephemeral:         true,
		NotAfter:          admission.Clock().Now().Add(self.settings.BurnerLife).UnixMilli(),
	}))
	admission.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		row := state.SidecarRow(self.burner)
		if row == nil || !row.GetEphemeral() || len(row.GetTagIds()) != 0 || !bytes.Equal(row.GetMemberId(), owner.MemberId.Bytes()) {
			return fmt.Errorf("the quick burner's row: %v", row)
		}
		return nil
	})
	return self.expectBurner(admission, sidecar.AclEvsDeposit)
}

// An EvsShare of the mailbox to the burner, signed by signer, ending at expires; the zero time ends it never.
func (self *fs19M8World) mailboxShare(net *sidecartest.AdmissionNet, signer *sidecartest.AdmissionDevice, expires time.Time) []byte {
	share := &protocol.EvsShare{Header: net.Header(), RepoId: self.mailboxId.Bytes(), Subject: self.burner.Bytes()}
	if !expires.IsZero() {
		share.Expires = expires.UnixMilli()
	}
	return net.Sign(signer, bridge.SignedType_SIGNED_EVS_SHARE, share)
}

// Fails unless, at every reader, the burner holds §8.6's ceiling and, on the mailbox, exactly the rights mailbox names,
// and nothing else: the config's read by a wrap, the vault's deposit, nothing on the general, record and secret repos,
// and the mailbox's key by a wrap exactly when it reads it, never by a leaf; it is no config writer, consented device
// or approver; and the exchange issues it exactly those scopes at both audiences.
func (self *fs19M8World) expectBurner(net *sidecartest.AdmissionNet, mailbox sidecar.AclEvsRights) error {
	if err := fs19M4ExpectRights(net, self.burner, map[sidecar.Id]sidecar.AclEvsRights{
		self.configId:  sidecar.AclEvsRead,
		self.notesId:   0,
		self.recordId:  0,
		self.vaultId:   sidecar.AclEvsDeposit,
		self.mailboxId: mailbox,
		self.secretId:  0,
	}); err != nil {
		return fmt.Errorf("the quick burner: %w", err)
	}
	reads := mailbox.Has(sidecar.AclEvsRead)
	now := net.Clock().Now()
	evs, gkm := sidecar.AclTokenAudienceEvs, sidecar.AclTokenAudienceGkm
	evsScopes := []string{
		aclScope(self.mailboxId, "r"), aclScope(self.mailboxId, "rw"), aclScope(self.mailboxId, "admin"), aclScope(self.mailboxId, "deposit"),
		aclScope(self.vaultId, "r"), aclScope(self.vaultId, "deposit"),
		aclScope(self.notesId, "r"), aclScope(self.recordId, "r"),
		aclScope(self.secretId, "r"), aclScope(self.secretId, "deposit"),
		aclScope(self.configId, "r"), aclScope(self.configId, "rw"),
	}
	evsGranted := []string{}
	if reads {
		evsGranted = append(evsGranted, aclScope(self.mailboxId, "r"))
	}
	evsGranted = append(evsGranted, aclScope(self.mailboxId, "deposit"), aclScope(self.vaultId, "deposit"), aclScope(self.configId, "r"))
	gkmScopes := []string{
		aclScope(self.mailboxId, "r"), aclScope(self.mailboxId, "rw"),
		aclScope(self.vaultId, "r"), aclScope(self.notesId, "r"),
		aclScope(self.configId, "r"), aclScope(self.configId, "rw"),
	}
	gkmGranted := []string{}
	if reads {
		gkmGranted = append(gkmGranted, aclScope(self.mailboxId, "r"))
	}
	gkmGranted = append(gkmGranted, aclScope(self.configId, "r"))
	net.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		if state.IsConfigWriter(self.burner) || acl.Consented(self.burner) || acl.ApprovalCapable(self.burner) {
			return errors.New("the quick burner writes the config, is consented or approves")
		}
		wrap := acl.CheckRepoMember(self.mailboxId, sidecar.AclRepoMember{SidecarId: self.burner, Form: sidecar.AclRepoMemberWrap}, now)
		leaf := acl.CheckRepoMember(self.mailboxId, sidecar.AclRepoMember{SidecarId: self.burner, Form: sidecar.AclRepoMemberLeaf, LeafCount: 2}, now)
		if wrap.Allowed != reads || leaf.Allowed {
			return fmt.Errorf("the quick burner's mailbox wrap %t and leaf %t, want %t and false", wrap.Allowed, leaf.Allowed, reads)
		}
		if err := aclExpectScopes(net, state, self.burner, evs, evsScopes, evsGranted); err != nil {
			return fmt.Errorf("the quick burner's: %w", err)
		}
		if err := aclExpectScopes(net, state, self.burner, gkm, gkmScopes, gkmGranted); err != nil {
			return fmt.Errorf("the quick burner's: %w", err)
		}
		return nil
	})
	return nil
}

// The laptop's share opens exactly the mailbox, at once; another ephemeral's opens nothing.
func (self *fs19M8World) share(net *sidecartest.AdmissionNet) error {
	expires := net.Clock().Now().Add(self.settings.ShareLife)
	// only a consented device of the owner shares an owner-bound repo (§8.5, §18.8's admission row); on T2 a
	// malicious api's append of the other ephemeral's share is refused at its position by every reader
	refused := self.mailboxShare(net, self.other, expires)
	net.MustRefuse(refused, sidecar.ErrConfigAuthority)
	if net.ForgedAppends() {
		pin := net.SequenceAnyway(bridge.AuthEntryKindStatement, refused)
		if verdict := net.VerdictAt(pin.GetVersion()); verdict.Accepted() || !errors.Is(verdict.Refusal, sidecar.ErrConfigAuthority) {
			return fmt.Errorf("the other ephemeral's forged share at %d: %v", pin.GetVersion(), verdict.Refusal)
		}
	}
	if err := self.expectBurner(net, sidecar.AclEvsDeposit); err != nil {
		return err
	}
	net.MustLand(self.mailboxShare(net, net.Owner(), expires))
	return self.expectBurner(net, sidecar.AclEvsRead|sidecar.AclEvsDeposit)
}

// The share's revocation, the laptop's RepoRevoke, drops the read and shrinks the mailbox's key holders at its
// position.
func (self *fs19M8World) revoke(net *sidecartest.AdmissionNet) error {
	verdict := net.MustLand(aclRepoRevoke(net, net.Owner(), self.mailboxId, self.burner))
	if err := self.expectBurner(net, sidecar.AclEvsDeposit); err != nil {
		return err
	}
	return aclExpectShrunkAt(net, self.mailboxId, verdict.Pin.GetVersion())
}

// A new share, the laptop's, lifting the revocation (§8.8's owner-bound standing revoke), opens the mailbox again,
// ending at its expires, which every reader finds as the mailbox's key holders' first expiry.
func (self *fs19M8World) shareExpiring(net *sidecartest.AdmissionNet) error {
	expires := net.Clock().Now().Add(self.settings.ExpiringShareLife)
	net.MustLand(self.mailboxShare(net, net.Owner(), expires))
	if err := self.expectBurner(net, sidecar.AclEvsRead|sidecar.AclEvsDeposit); err != nil {
		return err
	}
	return aclM6ExpectExpiry(net, self.mailboxId, time.UnixMilli(expires.UnixMilli()))
}

// The clock passes the share's expires, with no entry and no device online: the read ends at every reader, and the
// burner is no longer among the mailbox's key holders.
func (self *fs19M8World) expire(net *sidecartest.AdmissionNet) error {
	before := net.Tip()
	net.Wait(self.settings.ExpiringShareLife + self.settings.ExpiryMargin)
	if tip := net.Tip(); tip.GetVersion() != before.GetVersion() {
		return fmt.Errorf("the log moved from %d to %d while no device was online", before.GetVersion(), tip.GetVersion())
	}
	return self.expectBurner(net, sidecar.AclEvsDeposit)
}

// A third share, with no expires, opens the mailbox until the burner's end.
func (self *fs19M8World) shareUntilTheEnd(net *sidecartest.AdmissionNet) error {
	net.MustLand(self.mailboxShare(net, net.Owner(), time.Time{}))
	return self.expectBurner(net, sidecar.AclEvsRead|sidecar.AclEvsDeposit)
}

// The page's pagehide beacon reaps its client at once (§18.8's close row), and api's tick reaps its admission (§7.10's
// TICK, ephemeral admissions only): at every reader the burner is revoked at the tick, holds nothing, and the mailbox's
// and the config's key holders shrink there, the vault's not; its page's next poll is refused.
func (self *fs19M8World) unload(ctx context.Context, net *Net, admission *sidecartest.AdmissionNet) error {
	api, err := net.Api()
	if err != nil {
		return err
	}
	if status, err := self.page.Unload(ctx); err != nil || status != http.StatusNoContent {
		return fmt.Errorf("the quick burner's close beacon: %d %v", status, err)
	}
	reaps := api.Reaps()
	if len(reaps) != 1 || reaps[0].ClientId != self.page.ClientId() || !reaps[0].Close {
		return fmt.Errorf("the close beacon's reaps: %+v", reaps)
	}
	if _, leased := api.LeaseSeenTime(self.page.ClientId()); leased {
		return errors.New("the reaped client's lease stayed")
	}
	pin, err := admission.Tick(&bridge.ApiTick{ReapedSidecarIds: [][]byte{self.burner.Bytes()}})
	if err != nil {
		return fmt.Errorf("api's tick reaping the quick burner: %w", err)
	}
	tick := pin.GetVersion()
	if verdict := admission.VerdictAt(tick); !verdict.Accepted() {
		return fmt.Errorf("the tick at %d: %v", tick, verdict.Refusal)
	}
	if err := fs19M4ExpectRights(admission, self.burner, map[sidecar.Id]sidecar.AclEvsRights{
		self.configId:  0,
		self.notesId:   0,
		self.recordId:  0,
		self.vaultId:   0,
		self.mailboxId: 0,
		self.secretId:  0,
	}); err != nil {
		return fmt.Errorf("the reaped burner: %w", err)
	}
	now := admission.Clock().Now()
	admission.EveryAcl(func(state *sidecar.ConfigState, acl *sidecar.AclState) error {
		if revokedAt := state.SidecarRow(self.burner).GetRevokedAt(); revokedAt != tick {
			return fmt.Errorf("the reaped burner revoked at %d, not the tick's %d", revokedAt, tick)
		}
		nonReaders := acl.NonReaders(self.mailboxId, []sidecar.Id{self.burner}, now)
		if len(nonReaders) != 1 || nonReaders[0].Reason != sidecar.AclReasonRevoked {
			return fmt.Errorf("the mailbox's non-readers: %+v", nonReaders)
		}
		for _, repoId := range []sidecar.Id{self.mailboxId, self.configId} {
			if shrunkAt := state.ShrunkAt(repoId); shrunkAt != tick {
				return fmt.Errorf("%s's holders_shrunk_at %d, not the tick's %d", repoId, shrunkAt, tick)
			}
		}
		if shrunkAt := state.ShrunkAt(self.vaultId); tick <= shrunkAt {
			return fmt.Errorf("the vault, whose key the burner never held, shrank at %d", shrunkAt)
		}
		return nil
	})
	if _, status, err := self.page.Poll(ctx); err != nil || status != http.StatusUnauthorized {
		return fmt.Errorf("the reaped page's poll: %d %v", status, err)
	}
	return nil
}

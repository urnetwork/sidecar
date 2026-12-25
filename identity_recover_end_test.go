package sidecar

// A code-only recovery that ended without its admission (identity_recover_end.go): vetoed, voided, lapsed, refused at a
// later post or never kept, each files again at the person's next words and says why, by the code in effect; one that
// may still land files nothing more. A device admitted by another's signature meanwhile, and one whose code a rebind
// retired after its admission, anchor by the words all the same.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Fails the test unless the device's status, which nobody types a code for, says that the recovery ended and why.
func (self *recoverTestWorld) expectEnded(context string, why string) {
	self.t.Helper()
	kept, err := self.sidecar.Recovery()
	if err != nil || kept == nil || kept.Phase != SidecarRecoveryPending || !strings.HasPrefix(kept.Waiting, why) ||
		!strings.Contains(kept.Waiting, "type the recovery code") {
		self.t.Fatalf("%s: the status: %+v %v", context, kept, err)
	}
	if !self.sidecar.RecoveryAwaitingAnchor() {
		self.t.Errorf("%s: the gate lifted on the log's word", context)
	}
}

// Fails the test unless the words file a new proposal in place of the one named, whose window starts now, and whose
// answer says why, and unless that one then admits and anchors the device.
func (self *recoverTestWorld) expectFiledAgain(context string, endedId []byte, why string) {
	t := self.t
	t.Helper()
	result := self.mustRecover(SidecarRecoveryPending)
	if bytes.Equal(result.StatementId, endedId) || !result.Proposal || result.Entry == nil ||
		!strings.HasPrefix(result.Waiting, why) || !strings.Contains(result.Waiting, "recovery window") {
		t.Fatalf("%s: filed again: %+v", context, result)
	}
	if window := DefaultConfigRecoverySettings().Window; result.ActivatesAfter.Before(time.UnixMilli(self.net.timeMs).Add(window)) {
		t.Errorf("%s: the new window ends at %s", context, result.ActivatesAfter)
	}
	// it is one recovery again, which a restart resumes and nothing files twice
	posts := len(self.api.postsSoFar(t))
	self.restart()
	if again := self.mustRecover(SidecarRecoveryPending); !bytes.Equal(again.StatementId, result.StatementId) || len(self.api.postsSoFar(t)) != posts {
		t.Fatalf("%s: read again: %+v, %d posts from %d", context, again, len(self.api.postsSoFar(t)), posts)
	}
	self.wait(72 * testConfigHourMs)
	if activated := self.net.activate(result.StatementId); !activated.Accepted() {
		t.Fatalf("%s: the activation: %v", context, activated.Refusal)
	}
	self.mustRecover(SidecarRecoveryAnchored)
}

// §7.9's Recovery, void and the seven days: a personal network's owner has nothing but the words, so a proposal that a
// veto, a lapse or a fold after either ended is filed again at the next words, and never said to be still on its way.
func TestAnEndedRecoveryIsFiledAgain(t *testing.T) {
	cases := []struct {
		name string
		end  func(world *recoverTestWorld, proposalId []byte)
		why  string
	}{
		{name: "vetoed", why: recoveryEndVetoed, end: func(world *recoverTestWorld, proposalId []byte) {
			world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: proposalId})
		}},
		{name: "lapsed", why: recoveryEndClosed, end: func(world *recoverTestWorld, proposalId []byte) {
			world.wait(configStatementMaxLifetimeMs + testConfigHourMs)
			if verdict := world.net.tick(&bridge.ApiTick{}); !verdict.Accepted() {
				t.Fatalf("the tick past the seven days: %v", verdict.Refusal)
			}
		}},
		{name: "vetoed and folded", why: recoveryEndClosed, end: func(world *recoverTestWorld, proposalId []byte) {
			world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: proposalId})
			world.foldTo(2)
		}},
	}
	for _, c := range cases {
		world := newRecoverTestWorld(t, true)
		filed := world.mustRecover(SidecarRecoveryPending)
		c.end(world, filed.StatementId)
		if world.authority.PendingProposal(filed.StatementId) != nil {
			t.Fatalf("%s: the proposal is open still", c.name)
		}
		world.expectEnded(c.name, c.why)
		world.expectFiledAgain(c.name, filed.StatementId, c.why)
	}
}

// The log refuses the recovery filed in an ended one's place: the device still recovers by its code, so it signs nothing
// on the word of a log that no anchor has checked, says why the first ended, and files again at the next words.
func TestARefusedRefilingKeepsTheRecoveryItWouldReplace(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	filed := world.mustRecover(SidecarRecoveryPending)
	world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: filed.StatementId})
	world.api.answers = []string{"refused"}
	if result, err := world.recover(); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("a refused refiling: %+v, %v", result, err)
	}
	world.expectEnded("its refiling refused", recoveryEndVetoed)
	world.expectSigns("its refiling refused", "reader key", "own sign-out")
	world.restart()
	world.expectEnded("its refiling refused, after a restart", recoveryEndVetoed)
	world.expectFiledAgain("its refiling refused", filed.StatementId, recoveryEndVetoed)
}

// §7.9's void: a rebind ends the recovery its old code filed, and the person holds the newer words. The old ones are
// refused as retired, and the device still says why it waits; the new ones file again, where they were refused as
// another code while the first recovery stood.
func TestARebindsVoidLetsTheNewCodeRecover(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	filed := world.mustRecover(SidecarRecoveryPending)
	retired, fresh := world.words, recoverTestWords(t, 0x22)
	world.words = fresh
	if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryOtherCode) {
		t.Fatalf("another code while the recovery stands: %v", err)
	}
	genesisSha256 := sha256.Sum256(world.net.signedGenesis)
	world.bind(fresh, genesisSha256[:])
	world.expectEnded("voided", recoveryEndVoided)

	posts := len(world.api.postsSoFar(t))
	world.words = retired
	if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryUnbound) || len(world.api.postsSoFar(t)) != posts {
		t.Fatalf("the retired code: %v, %d posts from %d", err, len(world.api.postsSoFar(t)), posts)
	}
	world.expectEnded("voided, after the retired code", recoveryEndVoided)
	world.words = fresh
	world.expectFiledAgain("voided", filed.StatementId, recoveryEndVoided)
}

// The order of the record, the statement and its post (§7.9's restart row), where the statement is gone: a kill before it
// was kept posts the bytes the record holds; a refusal and a lapse, each met by the daemon's own repost, which nobody
// watches, file again at the next words. None is said to be on its way for good.
func TestARecoveryWhoseStatementIsGoneGoesOn(t *testing.T) {
	// never kept: nothing was posted, and the record's bytes go at the next words
	world := newRecoverTestWorld(t, true)
	world.api.answers = []string{"down"}
	filed := world.mustRecover(SidecarRecoveryPending)
	if err := world.sidecar.currentCoreSecrets().Delete(sidecarPendingStatementPrefix + hex.EncodeToString(filed.StatementId)); err != nil {
		t.Fatal(err)
	}
	world.restart()
	resumed := world.mustRecover(SidecarRecoveryPending)
	if !bytes.Equal(resumed.StatementId, filed.StatementId) || resumed.Entry == nil || resumed.ActivatesAfter.IsZero() {
		t.Fatalf("the record's own statement: %+v", resumed)
	}
	if posts := world.api.postsSoFar(t); len(posts) != 2 || !proto.Equal(posts[0], posts[1]) {
		t.Fatalf("%d posts, not the same bytes twice", len(posts))
	}

	// still unanswered: it waits, and files nothing else
	world = newRecoverTestWorld(t, true)
	world.api.answers = []string{"down", "down"}
	filed = world.mustRecover(SidecarRecoveryPending)
	if again := world.mustRecover(SidecarRecoveryPending); !bytes.Equal(again.StatementId, filed.StatementId) || again.Entry != nil {
		t.Fatalf("with the log away: %+v", again)
	}
	if pending, err := world.sidecar.pendingStatements(); err != nil || len(pending) != 1 {
		t.Fatalf("%d statements pending: %v", len(pending), err)
	}

	for _, c := range []struct {
		name string
		end  func(world *recoverTestWorld)
	}{
		{name: "refused", end: func(world *recoverTestWorld) {
			genesisSha256 := sha256.Sum256(world.net.signedGenesis)
			world.words = recoverTestWords(t, 0x22)
			world.bind(world.words, genesisSha256[:])
		}},
		{name: "lapsed unposted", end: func(world *recoverTestWorld) {
			world.wait(configStatementMaxLifetimeMs + testConfigHourMs)
			if verdict := world.net.tick(&bridge.ApiTick{}); !verdict.Accepted() {
				t.Fatalf("the tick past the seven days: %v", verdict.Refusal)
			}
		}},
	} {
		world := newRecoverTestWorld(t, true)
		world.api.answers = []string{"down"}
		filed := world.mustRecover(SidecarRecoveryPending)
		c.end(world)
		// the daemon's own repost, at its start
		world.restart()
		if err := world.sidecar.PostPendingStatements(world.ctx); err != nil {
			t.Fatalf("%s: the repost: %v", c.name, err)
		}
		if pending, err := world.sidecar.pendingStatements(); err != nil || len(pending) != 0 {
			t.Fatalf("%s: %d statements pending: %v", c.name, len(pending), err)
		}
		world.expectFiledAgain(c.name, filed.StatementId, recoveryEndRefused)
	}
}

// A recovery under way whose person finds their other device: that device's approval admits this one, and the words then
// hold the network to the genesis they signed, by the member's own wrap, and lift the gate. Until they are typed the
// gate stands, since the approval is the log's word alone.
func TestADeviceAnotherAdmittedAnchorsByItsWords(t *testing.T) {
	for _, forged := range []bool{false, true} {
		world := newRecoverTestWorld(t, true)
		world.mustRecover(SidecarRecoveryPending)
		identity := world.sidecar.currentIdentity()
		world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header: world.net.header(), NetworkId: world.net.networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
			IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, MemberId: world.memberId.Bytes(),
		})
		if kept, err := world.sidecar.Recovery(); err != nil || kept.Phase != SidecarRecoveryAdmitted {
			t.Fatalf("the status once admitted: %+v %v", kept, err)
		}
		world.expectSigns("admitted by the laptop", "reader key", "own sign-out")
		if forged {
			// a network whose head holds another genesis than the words signed stops it, whoever admitted it
			head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: newRecoverTestNetOwnedBy(t, "forger's device").signedGenesis})
			if err != nil {
				t.Fatal(err)
			}
			world.heads.forged = head
			if result, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryStopped) || result.Phase != SidecarRecoveryStopped {
				t.Fatalf("a forged head: %+v %v", result, err)
			}
			world.expectSigns("stopped", "own sign-out")
			continue
		}
		result := world.mustRecover(SidecarRecoveryAnchored)
		if !result.OfferRotate || world.sidecar.RecoveryAwaitingAnchor() || len(world.api.postsSoFar(t)) != 1 {
			t.Fatalf("the words after the approval: %+v, %d posts", result, len(world.api.postsSoFar(t)))
		}
		if !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "run"}) || len(world.groups.anchorErrs) != 1 || world.groups.anchorErrs[0] != nil {
			t.Fatalf("calls %v, anchors %v", world.groups.calls, world.groups.anchorErrs)
		}
		world.expectSigns("anchored", "owner confirm", "mls credential", "gen rotate", "evs push", "reader wrap", "reader key", "own sign-out", "another's revocation", "agent subkey")
	}
}

// A rebind after the admission and before the anchor retires the code this device recovers by, and the wraps with it.
// The words in effect anchor it in their place; others are refused, and what they were refused for changes nothing.
func TestARebindBeforeTheAnchorTakesTheNewerWords(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	world.groups.key = nil
	world.mustRecover(SidecarRecoveryAdmitted)
	filedBy := world.words
	world.words = recoverTestWords(t, 0x22)
	if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryOtherCode) {
		t.Fatalf("words that are not in effect: %v", err)
	}
	genesisSha256 := sha256.Sum256(world.net.signedGenesis)
	world.bind(world.words, genesisSha256[:])
	world.groups.key = world.configKey
	result := world.mustRecover(SidecarRecoveryAnchored)
	if !result.OfferRotate || len(world.api.postsSoFar(t)) != 1 {
		t.Fatalf("the newer words: %+v", result)
	}
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	record, err := loadSidecarRecoveryRecord(world.sidecar.currentCoreSecrets())
	if err != nil || !bytes.Equal(record.KeySha256, keys.KeySha256()) || len(record.Signed) != 0 {
		t.Errorf("the record: %+v %v", record, err)
	}
	world.words = filedBy
	if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryOtherCode) {
		t.Errorf("the retired words once anchored: %v", err)
	}
}

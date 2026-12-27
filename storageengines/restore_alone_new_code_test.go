//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package storageengines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Begins the recovery of a device that the test makes up, by code, in the log of the storage this device holds: what
// somebody else who has the words files. It waits its 72 hours there. The answer is that device's id.
func (self *testIsland) beginRecovery(code *sidecar.RecoveryCode, memberId sidecar.Id) sidecar.Id {
	self.t.Helper()
	keys, err := code.Keys()
	if err != nil {
		self.t.Fatal(err)
	}
	defer keys.Erase()
	client, err := self.running.ConfigFollower().WaitStanding(self.ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := client.CatchUp(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	header := func() *bridge.StatementHeader {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			self.t.Fatal(err)
		}
		return &bridge.StatementHeader{
			NetworkId: self.networkId.Bytes(), At: client.Pin(), Nonce: nonce,
			// a statement's longest life, so that it's still open once the restored storage lets its device in
			NotAfterMs: self.net.Clock().Now().Add(7 * 24 * time.Hour).UnixMilli(),
		}
	}
	marshal := func(message proto.Message) []byte {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			self.t.Fatal(err)
		}
		return encoded
	}
	_, identityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		self.t.Fatal(err)
	}
	sidecarId := sidecar.NewId()
	proposal := marshal(&protocol.AuthorityProposal{
		Header: header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT),
		Statement: marshal(&protocol.SidecarAdmit{
			Header: header(), NetworkId: self.networkId.Bytes(), SidecarId: sidecarId.Bytes(),
			IdentityPublicKey: sidecartest.IdentityPublicKeyOf(identityKey), IdentityAlg: "mldsa65-ed25519", MemberId: memberId.Bytes(),
		}),
	})
	signed, err := keys.Sign(memberId, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, proposal)
	if err != nil {
		self.t.Fatal(err)
	}
	log, err := self.running.CurrentStore().LogClient()
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := log.PostConfigDelta(self.ctx, marshal(signed)); err != nil {
		self.t.Fatalf("a recovery by the words: %v", err)
	}
	return sidecarId
}

// Binds code by the daemon's two calls, as ur keychain recovery-rotate does. The binding is asked for again while this
// device has no key of the network's settings yet.
func (self *testIsland) bindByDaemon(code *sidecar.RecoveryCode, unlock func(ctx context.Context, call *sidecar.DaemonCall) error) *sidecar.DaemonRecoveryBindReply {
	self.t.Helper()
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range sidecar.DaemonRecoveryMethods(&sidecar.DaemonRecoveryArgs{Unlock: unlock}) {
		methods[method.Name] = method
	}
	call := func(name string, params any) (any, error) {
		encoded, err := json.Marshal(params)
		if err != nil {
			self.t.Fatal(err)
		}
		method := methods[name]
		return method.Handler(self.ctx, &sidecar.DaemonCall{Params: encoded, NetworkId: self.networkId, Sidecar: self.running, Confirmed: method.Confirm})
	}
	answer, err := call(sidecar.DaemonMethodRecoveryAnchor, &sidecar.DaemonRecoveryScope{})
	if err != nil {
		self.t.Fatalf("what a new code signs: %v", err)
	}
	anchor := answer.(*sidecar.DaemonRecoveryAnchorReply)
	keys, err := code.Keys()
	if err != nil {
		self.t.Fatal(err)
	}
	defer keys.Erase()
	genesisSig, err := keys.SignGenesis(anchor.NetworkId, anchor.GenesisSha256)
	if err != nil {
		self.t.Fatal(err)
	}
	var reply *sidecar.DaemonRecoveryBindReply
	self.until("the new code is answered", func() bool {
		answer, err := call(sidecar.DaemonMethodRecoveryBind, &sidecar.DaemonRecoveryBindParams{
			SigningPublicKey: keys.SigningPublicKey(), XwingPublicKey: keys.XwingPublicKey(), GenesisSig: genesisSig,
		})
		if self.lastErr = err; errors.Is(err, sidecar.ErrRecoveryBindingNotReady) {
			return false
		}
		if err != nil {
			self.t.Fatalf("the new code: %v", err)
		}
		reply = answer.(*sidecar.DaemonRecoveryBindReply)
		return true
	})
	return reply
}

// Somebody else has the 12 words too, and their recovery was open when the export was made. In a network of this release
// the restored device's admission closes that one (decision 1368), but whoever began it still knows the words, so the
// storage serves nobody else until the person makes new words on it (decisions 1405 and 1421), after a restart too.
// Those are made while the storage is locked, by the calls that ur makes, and only once the person unlocked this computer.
// They end the lock-down, gkm has their copies of the keys, and the old words restore nothing more.
func TestNewWordsMadeOnTheLockedDeviceEndTheLockDown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId, ownerId := sidecar.NewId(), sidecar.NewId()
	api.SetPersonalOwner(networkId, ownerId)
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()
	newWords := func() (enter func() *sidecar.RecoveryCode) {
		t.Helper()
		code, err := sidecar.NewRecoveryCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return func() *sidecar.RecoveryCode {
			entered := *code
			return &entered
		}
	}
	words, after := newWords(), newWords()
	export := func(island *testIsland) sidecar.StorageFolder {
		t.Helper()
		folder, err := sidecar.NewStorageDirFolder(filepath.Join(t.TempDir(), "export"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := island.running.StorageExport(ctx, folder, nil); err != nil {
			t.Fatalf("the export: %v", err)
		}
		return folder
	}

	lost := newTestIsland(t, ctx, net, networkId, "lost")
	lost.startNetwork()
	if _, err := lost.running.BindRecoveryCode(ctx, words(), false, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatalf("the words' binding: %v", err)
	}
	const content = "written on the device that is lost"
	repoId := lost.writeNote(content)
	otherId := lost.beginRecovery(words(), ownerId)
	folder := export(lost)
	lost.instance.Close()

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	offer, err := alone.running.StorageImport(ctx, folder, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatalf("the export's check: %v", err)
	}
	recovery, err := alone.running.StorageRestoreAlone(ctx, offer, words(), sidecar.SidecarActConfirmed)
	if err != nil || recovery.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the restore: %+v %v", recovery, err)
	}
	stopTime()
	net.Clock().AdvanceTo(recovery.ActivatesAfter)
	stopTime = passTestTimeAt(ctx, net, restoreTestSecond)
	alone.until("the device is let in", func() bool {
		_, status, err := alone.running.StorageRestoreAloneStatus(ctx)
		return err == nil && status != nil && status.Admitted
	})
	done, err := alone.running.StorageRestoreAloneGoOn(ctx, words(), sidecar.SidecarActConfirmed, nil)
	if err != nil || done.Phase != sidecar.SidecarRecoveryAnchored {
		t.Fatalf("the words after the wait: %+v %v", done, err)
	}
	asksForNewWords := func(when string) {
		t.Helper()
		alone.until(when+" the locked storage asks for new words", func() bool {
			phase, status, err := alone.running.StorageRestoreAloneStatus(ctx)
			alone.lastErr = err
			if err == nil && phase == sidecar.StorageRestoreAloneNone {
				t.Fatalf("%s the storage serves everybody", when)
			}
			return err == nil && phase == sidecar.StorageRestoreAloneLocked && status.Admitted && status.NeedsNewCode
		})
	}
	asksForNewWords("after the old words")
	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.open()
	client, err := alone.running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatalf("the restored network: %v (%+v)", err, alone.running.ConfigFollower().Status())
	}
	asksForNewWords("after a restart")
	// the other recovery ended as this device was let in, so nothing in the log is left to say that somebody has the words
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if open := client.State().PendingProposals(); len(open) != 0 {
		t.Fatalf("still open in a network of this release: %v", open)
	}

	declined := func(context.Context, *sidecar.DaemonCall) error {
		return &sidecar.PersonUnlockRefusal{Reason: sidecar.PersonUnlockDeclined}
	}
	if reply := alone.bindByDaemon(after(), declined); reply.RefusalCode != sidecar.DaemonRecoveryUnlockPrefix+string(sidecar.PersonUnlockDeclined) || len(reply.KeySha256) != 0 {
		t.Fatalf("new words without the unlock: %+v", reply)
	}
	asksForNewWords("after new words without the unlock")
	over := alone.restoreOver()
	reply := alone.bindByDaemon(after(), func(context.Context, *sidecar.DaemonCall) error { return nil })
	if reply.RefusalCode != "" || reply.Pending || len(reply.ProposalId) != 0 || len(reply.PreviousKeySha256) == 0 || reply.Position == 0 {
		t.Fatalf("the new words: %+v", reply)
	}
	alone.untilPhase(sidecar.StorageRestoreAloneNone)
	select {
	case <-over:
	case <-ctx.Done():
		t.Fatal("no event says that the restore is over, so the app goes on asking for new words")
	}

	if client.Authority().Admission(otherId) != nil {
		t.Fatal("the other recovery let its device in")
	}
	keysArgs, err := alone.running.GkmApiArgs()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sidecar.NewGkmApi(keysArgs)
	if err != nil {
		t.Fatal(err)
	}
	// a client of the test's own, which no state gives its repos
	keys.SetRepoScopes([]sidecar.GkmRepoScope{{RepoId: repoId, Role: sidecar.GkmScopeRoleRead}})
	alone.until("the keys are kept for the new words", func() bool {
		alone.lastErr = keys.CheckRecoveryCoverage(ctx, ownerId, reply.KeySha256)
		return alone.lastErr == nil
	})
	alone.requireNote("after the new words", repoId, content)

	// what is exported from now on goes by the new words alone
	folder = export(alone)
	alone.instance.Close()
	next := newTestIsland(t, ctx, net, networkId, "next")
	next.untilPhase(sidecar.StorageRestoreAloneReady)
	if offer, err = next.running.StorageImport(ctx, folder, sidecar.SidecarActConfirmed); err != nil {
		t.Fatalf("the next export's check: %v", err)
	}
	if _, err := next.running.StorageRestoreAlone(ctx, offer, words(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoverCodeReplaced) {
		t.Fatalf("the old words over the next export: %v", err)
	}
	if again, err := next.running.StorageRestoreAlone(ctx, offer, after(), sidecar.SidecarActConfirmed); err != nil || again.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the new words over the next export: %+v %v", again, err)
	}
}

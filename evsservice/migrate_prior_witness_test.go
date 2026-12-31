package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestMigratePriorWitnessKeepsTheSignedPrefixAndVerifiesItsTail(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	start := sidecar.EvsChainStart(repoId, refId)
	first := world.sourceOnlyPush(refId, 0, start)
	statement, err := sidecar.ParseEvsStatement(first.GetStatement())
	if err != nil {
		t.Fatal(err)
	}
	prior := world.migrationId
	cut := sidecar.EvsChainNext(start, sidecar.Id(statement.Push.GetPushId()), statement.Sha256)
	pin := world.check.auth.Pin()
	refs := sidecar.NewEvsMovedRefs(repoId)
	refs.Add(refId, 1, cut)
	proof, _ := refs.Proof(refId)
	sign := func(at *bridge.AuthPin, proof *protocol.EvsMerkleProof) []byte {
		t.Helper()
		signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(world.check.otherKey, world.adminId)), &sidecar.EvsMovedArgs{
			RepoId: repoId, RefId: refId, Version: 1, Chain: cut,
			MigrationId: prior, SourceGenesisSha256: world.genesis[:], Auth: at, RefsProof: proof,
		})
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	original, unproven := sign(pin, proof), sign(pin, nil)
	otherLog := proto.Clone(pin).(*bridge.AuthPin)
	otherLog.Chain[0] ^= 1
	offLine := sign(otherLog, proof)

	// A newer verified admin drives this whole move. The first merge's original signer is no longer an admin, so the first
	// merge's entry says what it brought (decision 1439).
	brought := world.brought()
	brought.RefsSha256 = refs.Digest()
	world.entry.Repos = []sidecar.ConfigHostedMergeRepo{brought}
	world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId}, world.check.signerId)
	world.auth.grant(world.check.signerId, repoId, sidecar.AclEvsAdmin)
	world.token = world.pushFixture.token(world.check.signerId, "admin")
	world.migrationId = testId("same-lineage move")
	world.arriving()
	path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
	witness := func(raw []byte) *protocol.EvsMigrateRequest {
		return &protocol.EvsMigrateRequest{Moved: raw}
	}
	stage := path + "&prior_witness=stage"
	requireRefusal(t, world.call(world.token, http.MethodPost, stage, witness(original)), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, world.call(world.token, http.MethodPost, world.wholeOpenPath(path, 1), &protocol.EvsMigrateRequest{}),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if world.repoObject().GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatal("the legacy arrival was converted")
	}
	world.wholeArriving()
	world.bindWhole(path, 1)
	requireRefusal(t, world.call(world.token, http.MethodPost, stage, witness(offLine)), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, world.call(world.token, http.MethodPost, stage, witness(unproven)), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, world.call(world.token, http.MethodPost, path+"&prior_version=1", first), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
	world.requireCommitted(world.call(world.token, http.MethodPost, stage, witness(original)), 1)
	requireRefusal(t, world.activateWhole(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if _, err := world.cluster.Head(world.ctx, ReseedKey(repoId, refId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("an unverified prior marker was visible at reseed/: %v", err)
	}
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=1", first), 1)
	if world.head().Head.GetAuth() != nil {
		t.Fatal("the arriving ref inherited the older source's authorization pin")
	}

	unjudgedTail := world.sourceOnlyPush(refId, 1, cut)
	if result := world.call(world.token, http.MethodPost, path+"&prior_version=2", unjudgedTail); result.Code == http.StatusOK {
		t.Fatal("a source-only signer was accepted past the prior witness")
	}
	if world.head().Version() != 1 {
		t.Fatal("the refused source-only tail advanced the head")
	}
	sourceGroup := world.check.groupId
	world.check.groupId = world.groupId
	commitment := world.putGenerationTwo(sidecar.GkmCauseRemove)
	tail := world.planAtTwo(commitment)
	world.create(tail, "same log tail")
	body := world.reseedBody(tail)
	world.check.groupId = sourceGroup
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=2",
		&protocol.EvsMigrateRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}), 2)
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_witness=verify", witness(original)), 1)
	if recorder := world.activateWhole(); recorder.Code != http.StatusOK {
		t.Fatalf("activate a continued repo: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	if state := world.repoObject(); state.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || state.GetMovedGkmFloor() != 1 {
		t.Fatalf("the prior verified group floor was not carried: %v", state)
	}
	reply := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if reply.head.GetVersion() != 2 || len(reply.objects) != 1 || !bytes.Equal(reply.objects[0].GetBody(), original) {
		t.Fatal("the continued ref did not serve its unchanged former witness")
	}
}

// Bases have passed the pin of an earlier merge's EvsMoved by the time the store moves whole. The store it comes to takes
// the witness as a reader does and serves it unchanged. A log with that merge's entry judges it by the exact content that
// the entry names (decision 1439), whoever stands. In one without, the witness counts while its signer administers the
// repo, and one of a signer that does so no more waits for another repo admin's. One under another key is refused.
func TestMigratePriorWitnessIsTakenPastTheBasesThatFoldedItsPin(t *testing.T) {
	for _, c := range []struct {
		name           string
		stands, forged bool
		// the log has the merge's entry, and the witness its proof
		entry, proven bool
		taken         bool
	}{
		{name: "a signer that stands", stands: true, taken: true},
		{name: "a signer that is gone"},
		{name: "a signer that is gone, its proof beside no entry", proven: true},
		{name: "another key", stands: true, forged: true},
		{name: "what the entry names, of a signer that stands", stands: true, entry: true, proven: true, taken: true},
		{name: "what the entry names, of a signer that is gone", entry: true, proven: true, taken: true},
		{name: "what the entry names, under another key", stands: true, forged: true, entry: true, proven: true},
		{name: "no proof beside an entry", stands: true, entry: true},
	} {
		func() {
			world := newMergeArrivalFixture(t)
			check := world.check
			repoId, refId := check.repoId, check.refId
			start := sidecar.EvsChainStart(repoId, refId)
			first := world.sourceOnlyPush(refId, 0, start)
			statement, err := sidecar.ParseEvsStatement(first.GetStatement())
			if err != nil {
				t.Fatal(c.name+":", err)
			}
			key := check.otherKey
			if c.forged {
				key = check.signingKey
			}
			pin := check.auth.Pin()
			cut := sidecar.EvsChainNext(start, sidecar.Id(statement.Push.GetPushId()), statement.Sha256)
			refs := sidecar.NewEvsMovedRefs(repoId)
			refs.Add(refId, 1, cut)
			var proof *protocol.EvsMerkleProof
			if c.proven {
				proof, _ = refs.Proof(refId)
			}
			witness, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(key, world.adminId)), &sidecar.EvsMovedArgs{
				RepoId: repoId, RefId: refId, Version: 1, Chain: cut,
				MigrationId: world.migrationId, SourceGenesisSha256: world.genesis[:], Auth: pin, RefsProof: proof,
			})
			if err != nil {
				t.Fatal(c.name+":", err)
			}
			if c.entry {
				brought := world.brought()
				brought.RefsSha256 = refs.Digest()
				world.entry.Repos = []sidecar.ConfigHostedMergeRepo{brought}
			} else {
				world.entry = nil
			}
			admins := []sidecar.Id{check.signerId}
			if c.stands {
				admins = append(admins, world.adminId)
			}
			world.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, admins...)
			check.authLog.Retain(check.auth.Pin().GetVersion())
			if _, err := check.auth.At(pin); !errors.Is(err, sidecar.ErrGkmAuthNotRetained) {
				t.Fatalf("%s: the witness's pin: %v", c.name, err)
			}
			world.auth.grant(check.signerId, repoId, sidecar.AclEvsAdmin)
			world.token = world.pushFixture.token(check.signerId, "admin")
			world.migrationId = testId("whole move long after the merge")
			world.wholeArriving()
			path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
			world.bindWhole(path, 1)
			body := &protocol.EvsMigrateRequest{Moved: witness}
			staged := world.call(world.token, http.MethodPost, path+"&prior_witness=stage", body)
			if !c.taken {
				requireRefusal(t, staged, http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
				return
			}
			world.requireCommitted(staged, 1)
			world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=1", first), 1)
			world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_witness=verify", body), 1)
			if response := world.activateWhole(); response.Code != http.StatusOK {
				t.Fatalf("%s: activate: %d %s", c.name, response.Code, refusalOf(t, response).GetCode())
			}
			reply := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
			if reply.head.GetVersion() != 1 || len(reply.objects) != 1 || !bytes.Equal(reply.objects[0].GetBody(), witness) {
				t.Fatal(c.name + ": the moved ref does not serve its witness unchanged")
			}
		}()
	}
}

func TestMigratePriorWitnessKeepsTheLegacyRecoveryMarker(t *testing.T) {
	fixture := newMigrateFixture(t)
	fixture.wholeArriving()
	check := fixture.check
	fixture.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, check.otherId)
	token := fixture.token(fixture.adminId, "admin")
	path := "/migrate?migration=" + sidecar.EvsKeyId(fixture.migrationId)
	if response := fixture.call(token, http.MethodPost, fixture.wholeOpenPath(path, 0), &protocol.EvsMigrateRequest{}); response.Code != http.StatusOK {
		t.Fatalf("bind legacy recovery marker: %d", response.Code)
	}
	var raw []byte
	for version := 1; version <= 2; version++ {
		plan := fixture.kept()
		fixture.create(plan, "path-"+strconv.Itoa(version))
		body := fixture.reseedBody(plan)
		fixture.requireCommitted(fixture.call(token, http.MethodPost, path,
			&protocol.EvsMigrateRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}), uint64(version))
		if version == 1 {
			chain := [32]byte(fixture.head().Head.GetChain())
			var err error
			raw, err = sidecar.SignEvsReseed(checkTestSign(check.otherKey, check.otherId), check.repoId, check.refId, 1, chain, []byte("earlier recovery"))
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	marker := &protocol.EvsMigrateRequest{Statement: raw}
	fixture.requireCommitted(fixture.call(token, http.MethodPost, path+"&prior_witness=stage", marker), 1)
	fixture.requireCommitted(fixture.call(token, http.MethodPost, path+"&prior_witness=verify", marker), 1)
	if held := fixture.engine.readReseedStatement(fixture.ctx, fixture.cluster, check.repoId, check.refId); !bytes.Equal(held, raw) {
		t.Fatal("the recovery marker's signed bytes changed")
	}
}

// A log's state that names its config writers, none of them left.
type priorWitnessTestView struct {
	*sidecartest.FakeGkmAuthView
	repo *protocol.AclRepo
}

func (self *priorWitnessTestView) Repo(repoId sidecar.Id) *protocol.AclRepo { return self.repo }

func (self *priorWitnessTestView) IsConfigWriter(sidecarId sidecar.Id) bool { return false }

func (self *priorWitnessTestView) Acl() (*sidecar.AclState, error) {
	return nil, errors.New("no roles in this state")
}

// The device that recovered a Team's record into the store it leaves is no admin of it any more, as its person's role ended.
// What it signed of the record's past is still taken along, until its own row in the record is removed.
func TestMigratePriorWitnessOutlivesItsSignersRole(t *testing.T) {
	check := newCheckFixture(t)
	engine := &EvsEngine{settings: DefaultEvsSettings()}
	chain := sidecar.EvsChainStart(check.repoId, check.refId)
	raw, err := sidecar.SignEvsReseed(checkTestSign(check.otherKey, check.otherId), check.repoId, check.refId, 1, chain, []byte("earlier recovery"))
	if err != nil {
		t.Fatal(err)
	}
	row := &protocol.AclRepoAdminRow{SidecarId: check.otherId.Bytes(), Signer: check.otherId.Bytes(), At: 1}
	view := &priorWitnessTestView{FakeGkmAuthView: check.auth, repo: &protocol.AclRepo{
		RepoId: check.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD, Admins: []*protocol.AclRepoAdminRow{row},
	}}
	if sidecar.EvsRepoAdminIn(view, check.repoId, check.otherId) {
		t.Fatal("the device administers the record past its person's role")
	}
	witness, err := engine.migrationPriorWitness(view, check.repoId, nil, raw)
	if err != nil || witness.refId != check.refId || witness.version != 1 || !bytes.Equal(witness.signed, raw) {
		t.Fatalf("the witness of a device whose person's role ended: %+v, %v", witness, err)
	}
	row.RemovedAt = 9
	if _, err := engine.migrationPriorWitness(view, check.repoId, nil, raw); !errors.Is(err, sidecar.ErrEvsStatementRefused) {
		t.Fatalf("the witness of a device whose row was removed: %v", err)
	}
}

func (self *mergeArrivalFixture) bindWhole(path string, floor uint64) {
	self.t.Helper()
	response := self.call(self.token, http.MethodPost, self.wholeOpenPath(path, floor), &protocol.EvsMigrateRequest{})
	if response.Code != http.StatusOK {
		self.t.Fatalf("bind the source's exact floor: %d", response.Code)
	}
	repo := self.repoObject()
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || !sidecar.EvsRepoWholeSourceBound(repo) || repo.GetMovedGkmFloor() != floor {
		self.t.Fatalf("the whole arrival did not retain its expected floor: %v", repo)
	}
	// Merge-era readers reject every persisted state after MERGE_SEALED. They cannot interpret a whole
	// arrival as legacy ARRIVING, even though its protobuf field numbers are unchanged.
	if repo.GetState() <= protocol.EvsRepoState_EVS_REPO_MERGE_SEALED {
		self.t.Fatal("the durable whole-arrival state was visible to a merge-era reader")
	}
}

// The fixture's group forms model the exact frozen source inventory that the real mover binds.
func (self *migrateFixture) wholeOpenPath(path string, floor uint64) string {
	self.t.Helper()
	repoId := self.check.repoId
	inventory := sidecar.NewGkmWholeFormsInventory(repoId)
	infos, more, err := self.cluster.List(self.ctx, evsGkmFormPrefix(repoId), "", self.settings.ShredListPageCount)
	if err != nil || more {
		self.t.Fatalf("the fixture's GroupForm inventory: %v", err)
	}
	for _, info := range infos {
		_, raw, err := evsReadGroupForm(self.ctx, self.cluster, repoId, info.Key, self.settings.GenerationRecordMaxByteCount)
		if err != nil {
			self.t.Fatal(err)
		}
		if err := inventory.Add(info.Key, sha256.Sum256(raw)); err != nil {
			self.t.Fatal(err)
		}
	}
	return path + "&prior_witness=open&source_gkm_floor=" + strconv.FormatUint(floor, 10) +
		"&source_group_forms=" + hex.EncodeToString(inventory.Bytes())
}

func TestMigratePriorWitnessRequiresTheExactFrozenGroupFloor(t *testing.T) {
	for _, wrong := range []uint64{0, 2} {
		func(t *testing.T) {
			world := newMergeArrivalFixture(t)
			world.migrationId = testId("same-lineage move")
			world.wholeArriving()
			path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
			world.bindWhole(path, wrong)
			response := world.call(world.token, http.MethodPost, world.wholeOpenPath(path, 1), &protocol.EvsMigrateRequest{})
			requireRefusal(t, response, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
			requireRefusal(t, world.activateWhole(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
			if world.repoObject().GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING {
				t.Fatal("an unchecked source floor left the hidden arrival")
			}
		}(t)
	}
}

// The state's next position: the device that signed the fixture's form is revoked. Its row and its key stay, as the log
// keeps them, and its member is an Owner still, so only the revocation says that it signs no form now.
func (self *mergeArrivalFixture) appendFormSignerRevoked() {
	check := self.check
	rows := sidecartest.FakeGkmAuthRows(&protocol.AclRepo{
		RepoId: check.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		Admins: []*protocol.AclRepoAdminRow{{SidecarId: check.signerId.Bytes(), At: 1}},
	})
	standing, member := sidecartest.FakeGkmAuthMemberDevices(testId("check member"), check.signerId)
	gone, _ := sidecartest.FakeGkmAuthMemberDevices(testId("check member"), self.adminId)
	gone[0].RevokedAt = 1
	rows.Sidecars, rows.Members = append(standing, gone...), []*bridge.MemberRow{member}
	check.auth = check.authLog.Append(&sidecartest.FakeGkmAuthFixture{
		Rows: rows,
		IdentityKeys: map[sidecar.Id][]byte{
			check.signerId: checkTestPublicKey(check.signingKey),
			self.adminId:   checkTestPublicKey(check.otherKey),
		},
		RepoReaders: map[sidecar.Id][]sidecar.Id{check.repoId: {check.signerId}},
		RepoWriters: map[sidecar.Id][]sidecar.Id{check.repoId: {check.signerId}},
	})
}

// The device that once merged the repo in is gone by the time its store moves whole, and a base has passed its form. The
// source took the form while that device might sign one, so the move still activates over the form's exact ladder, and over
// no other ladder and no form under another key.
func TestMigrateWholeWitnessActivatesOnceTheEarlierMergesDeviceIsGone(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(world *mergeArrivalFixture)
		opens  bool
	}{
		{name: "its form and ladder as they were", change: func(*mergeArrivalFixture) {}, opens: true},
		{name: "a form of another ladder", change: func(world *mergeArrivalFixture) {
			world.putGroupForm(sha256.Sum256([]byte("another ladder")))
		}},
		{name: "a form under another key", change: func(world *mergeArrivalFixture) {
			key := world.check.otherKey
			world.check.otherKey = world.check.signingKey
			world.retainGroupForm()
			world.check.otherKey = key
		}},
	} {
		func() {
			world := newMergeArrivalFixture(t)
			check := world.check
			c.change(world)
			formed := check.auth.Pin()
			world.appendFormSignerRevoked()
			check.authLog.Retain(check.auth.Pin().GetVersion())
			if _, err := check.auth.At(formed); !errors.Is(err, sidecar.ErrGkmAuthNotRetained) {
				t.Fatalf("%s: the form's pin: %v", c.name, err)
			}
			if err := sidecar.GkmFormSignerAllowed(check.auth, check.repoId, world.adminId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
				t.Fatalf("%s: the device that merged the repo in may sign a form still: %v", c.name, err)
			}
			world.auth.grant(check.signerId, check.repoId, sidecar.AclEvsAdmin)
			world.token = world.pushFixture.token(check.signerId, "admin")
			world.migrationId = testId("whole move after the merge's device is gone")
			world.wholeArriving()
			world.bindWhole("/migrate?migration="+sidecar.EvsKeyId(world.migrationId), 1)
			response := world.activateWhole()
			if c.opens {
				if response.Code != http.StatusOK {
					t.Fatalf("%s: activate: %d %s", c.name, response.Code, refusalOf(t, response).GetCode())
				}
				if repo := world.repoObject(); repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || repo.GetMovedGkmFloor() != 1 {
					t.Fatalf("%s: the repo stands as %v", c.name, repo)
				}
				return
			}
			requireRefusal(t, response, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
			if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING {
				t.Fatalf("%s: the repo reached %s", c.name, state)
			}
		}()
	}
}

func TestMigrateWholeWitnessReadsOnlyTheMatchingArrivalLadder(t *testing.T) {
	world := newMergeArrivalFixture(t)
	world.migrationId = testId("whole generation replay")
	world.wholeArriving()
	world.bindWhole("/migrate?migration="+sidecar.EvsKeyId(world.migrationId), 1)
	repoId, groupId, auth := world.check.repoId, world.groupId, world.check.auth
	generations := world.engine.generations
	readAsOrdinary := func() {
		t.Helper()
		if got, err := generations.Read(world.ctx, world.cluster, repoId, groupId, 1, auth); got != nil ||
			!errors.Is(err, sidecar.ErrGkmAuthentication) {
			t.Fatalf("ordinary resolution used a hidden arrival's ladder: %v, %v", got, err)
		}
	}
	readAsOrdinary()
	arrival := world.repoObject()
	record, err := generations.read(world.ctx, world.cluster, repoId, groupId, 1, auth, arrival)
	if err != nil || record == nil || !bytes.Equal(record.GetGroupId(), world.check.groupId.Bytes()) {
		t.Fatalf("the exact whole replay could not read its prior generation: %v, %v", record, err)
	}
	readAsOrdinary()
	arrival.MigrationId = testId("another prior arrival").Bytes()
	if got, err := generations.read(world.ctx, world.cluster, repoId, groupId, 1, auth, arrival); got != nil ||
		!errors.Is(err, sidecar.ErrGkmAuthentication) {
		t.Fatalf("another arrival could read the carried ladder: %v, %v", got, err)
	}
}

func TestMigrateWholeWitnessChecksTheDestinationZeroFloor(t *testing.T) {
	fixture := newMigrateFixture(t)
	token := fixture.token(fixture.adminId, "admin")
	path := "/migrate?migration=" + sidecar.EvsKeyId(fixture.migrationId) + "&prior_witness=open&source_gkm_floor=0&no_prior=1"
	fixture.putRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_ARRIVING, MigrationId: fixture.migrationId.Bytes(), MovedGkmFloor: 1,
	})
	requireRefusal(t, fixture.call(token, http.MethodPost, path, &protocol.EvsMigrateRequest{}),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	fixture.arriving()
	if reply := fixture.call(token, http.MethodPost, path, &protocol.EvsMigrateRequest{}); reply.Code != http.StatusOK {
		t.Fatalf("the healthy arrival needed no witness state: %d", reply.Code)
	}
	if state := fixture.repoObject(); state.GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING || state.GetMovedGkmFloor() != 0 {
		t.Fatalf("the healthy arrival was changed: %v", state)
	}
}

func TestMigrateWholeWitnessRequiresTheFrozenFormInventory(t *testing.T) {
	world := newMergeArrivalFixture(t)
	world.migrationId = testId("whole move with an extra form")
	world.wholeArriving()
	world.bindWhole("/migrate?migration="+sidecar.EvsKeyId(world.migrationId), 1)
	prefix := evsGkmFormPrefix(world.check.repoId)
	_, raw, err := evsReadGroupForm(world.ctx, world.cluster, world.check.repoId, prefix+keyNumber(1), world.settings.GenerationRecordMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.cluster.PutIfNoneMatch(world.ctx, prefix+keyNumber(2), raw, nil); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, world.activateWhole(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING {
		t.Fatalf("the mismatching form inventory reached %s", state)
	}
}

// Placement itself excludes legacy write admission. Even a replay-capable holder stays closed until the exact
// source inventory is bound, including when the source has no prior witness and its floor is zero.
func TestMigrateWholeWitnessPlacementReservesTheDestinationBeforeIntake(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, migrationId := testId("whole repo"), testId("whole admin"), testId("whole move")
	fixture.projectRepo(repoId, admin)
	base := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	id := sidecar.EvsKeyId(migrationId)
	token := fixture.token(admin, repoScope(repoId, "admin"))
	// asked again in the other form it is the same arrival, not a second one
	for _, text := range []string{id, migrationId.String()} {
		if result := fixture.serve(http.MethodPut, base+"?migration=whole-"+text, token, nil); result.Code != http.StatusOK {
			t.Fatalf("reserve the whole arrival: %d %s", result.Code, refusalOf(t, result).GetCode())
		}
	}
	if repo := fixture.repoObject(repoId); repo.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING ||
		sidecar.EvsRepoOpenArrival(repo) || !bytes.Equal(repo.GetMigrationId(), migrationId.Bytes()) {
		t.Fatalf("placement did not reserve a closed whole arrival: %v", repo)
	}
	requireRefusal(t, fixture.serve(http.MethodPut, base+"?migration="+id, token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	// it is the repo itself that stands there, so nobody who watches the store hears of another
	if count := fixture.host.Metrics.Value("urnetwork_evs_alarms_total", "repo_mismatch"); count != 0 {
		t.Errorf("a place refused for the repo's own arrival raised %v alarms that the store holds another repo", count)
	}
	requireRefusal(t, fixture.serve(http.MethodPost, base+"/activate", token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
	replay := base + "/migrate?migration=" + id
	requireRefusal(t, fixture.serve(http.MethodPost, replay, token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
	open := replay + "&prior_witness=open&source_gkm_floor=0&no_prior=1"
	requireRefusal(t, fixture.serve(http.MethodPost, open, token, nil),
		http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	forms := sidecar.NewGkmWholeFormsInventory(repoId).Bytes()
	for _, text := range []string{id, migrationId.String()} {
		result := fixture.serve(http.MethodPost, strings.Replace(open, id, text, 1)+"&source_group_forms="+hex.EncodeToString(forms), token, nil)
		if result.Code != http.StatusOK {
			t.Fatalf("bind the frozen zero-floor source: %d %s", result.Code, refusalOf(t, result).GetCode())
		}
	}
	if repo := fixture.repoObject(repoId); !sidecar.EvsRepoOpenArrival(repo) ||
		repo.GetMovedGkmFloor() != 0 || !bytes.Equal(repo.GetMigrationGroupForms(), forms) {
		t.Fatalf("binding did not open the same reserved arrival: %v", repo)
	}

	legacy := testId("ordinary arrival was already writable")
	fixture.projectRepo(legacy, admin)
	base = "/evs/v1/repos/" + sidecar.EvsKeyId(legacy)
	token = fixture.token(admin, repoScope(legacy, "admin"))
	if result := fixture.serve(http.MethodPut, base+"?migration="+id, token, nil); result.Code != http.StatusOK {
		t.Fatalf("place an ordinary arrival: %d", result.Code)
	}
	requireRefusal(t, fixture.serve(http.MethodPut, base+"?migration=whole-"+id, token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if repo := fixture.repoObject(legacy); repo.GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatalf("a late whole placement moved the ordinary reservation: %v", repo)
	}
}

// A store that moved away comes back whole into its own tombstone (QD-1559), under another migration alone, and only once
// its frees are done and nothing of the earlier copy is left: a whole history arrives in an empty place.
func TestMigrateWholeWitnessPlacementReturnsToItsTombstone(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, away, back := testId("returning repo"), testId("returning admin"), testId("the move away"), testId("the move back")
	caller := admin
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	placeAt := func(query string) *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPut, path+query, fixture.token(caller, repoScope(repoId, "admin")), nil)
	}
	place := func(migrationId sidecar.Id) *httptest.ResponseRecorder {
		return placeAt("?migration=whole-" + sidecar.EvsKeyId(migrationId))
	}
	fixture.activeRepo(repoId, admin)
	fixture.moveOut(repoId, admin, away, protocol.EvsStoreMode_EVS_STORE_ISLAND)

	left := HeadKey(repoId, testId("a ref"))
	cluster := fixture.rawCluster("meta-1")
	if _, err := cluster.PutIfNoneMatch(t.Context(), left, []byte("the earlier copy's head"), nil); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, place(away), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	// it waits for both passes of the frees, begun or not
	host := fixture.host.ServiceHost()
	fixture.clock.Advance(evsShredSettleWait)
	for _, final := range []bool{false, true} {
		requireRefusal(t, place(back), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, away, final)); err != nil {
			t.Fatalf("the frees, final %t: %v", final, err)
		}
		if !final {
			fixture.clock.Advance(evsShredStragglerWait)
		}
	}
	if _, err := cluster.Head(t.Context(), left); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the frees left the earlier copy's head: %v", err)
	}
	requireRefusal(t, place(away), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	// by another admin of the repo than the device that created it, which alone resumes an ordinary create
	caller = testId("the move back's driver")
	fixture.auth.grant(caller, repoId, sidecar.AclEvsAdmin)
	requireRefusal(t, placeAt(""), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	// the frees ended just now: the call that turns the tombstone waits out a delete of theirs still on its way
	returned := place(back)
	requireRefusal(t, returned, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	if wait := refusalOf(t, returned).GetRetryAfterMs(); int64(wait) != evsShredSettleWait.Milliseconds() {
		t.Fatalf("the return waits %d ms", wait)
	}
	fixture.clock.Advance(evsShredSettleWait)
	for range 2 {
		if result := place(back); result.Code != http.StatusOK {
			t.Fatalf("the return: %d %s", result.Code, refusalOf(t, result).GetCode())
		}
	}
	repo := fixture.repoObject(repoId)
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || !bytes.Equal(repo.GetMigrationId(), back.Bytes()) ||
		repo.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED || sidecar.EvsRepoOpenArrival(repo) {
		t.Fatalf("the tombstone turned %v", repo)
	}
}

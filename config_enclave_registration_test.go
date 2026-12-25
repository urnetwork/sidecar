// The enclaves feature as this build registers it (QD-1890, question cloud-fake-tee-fs145-enclaves-feature-unregistered,
// option 1), and the reader audit it rests on: every reader this build ships, a device's log, a second device's replay,
// the gates' rows-only log from genesis (evs, gkm, sockets, dns and the broker through AclGateCache, api's sequencer
// through the same ConfigLog) and a gate's cold restore from a folded base, reaches the same verdict on each of
// ENC-M14-03's rules and holds the same rows, and api's base check takes a base turning the feature on.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The feature registers the QD-2124 fragment for the joint feature policy. The core route states it and api's base
// check takes a base turning it on with this release's set, refusing it with a set that lacks it. A network's first
// head turning it on is config_bootstrap_test.go's, which holds the first head to AuthFeaturesImplemented.
func TestEnclavesFeatureRegistered(t *testing.T) {
	if AuthFeaturesImplemented()&AuthFeatureEnclaves == 0 {
		t.Fatal("this build does not implement the enclaves feature")
	}
	index := slices.IndexFunc(authFeatureRegistrations, func(registration *authFeatureRegistration) bool {
		return registration.feature == AuthFeatureEnclaves
	})
	if index < 0 || len(aclImplicitEnclaves) == 0 || !bytes.Equal(authFeatureRegistrations[index].fragment, aclImplicitEnclaves) {
		t.Fatalf("the enclaves registration: %d", index)
	}
	if query := syncCoreQuery(); !strings.Contains(query, "enclaves") {
		t.Fatalf("the core route states %q", query)
	}

	net := newTestConfigNet(t)
	state := net.log.State()
	rows := testConfigMarshal(t, &bridge.ProjectionRows{
		Settings: &bridge.ProjectionSettings{AuthFeatures: uint32(state.AuthFeatures() | AuthFeatureEnclaves)},
	})
	if err := configCheckBaseAuthFeatures(state, &bridge.ProjectionHeader{}, rows, AuthFeaturesImplemented()); err != nil {
		t.Fatalf("api's check of a base turning enclaves on: %v", err)
	}
	if err := configCheckBaseAuthFeatures(state, &bridge.ProjectionHeader{}, rows, AuthFeaturesImplemented()&^AuthFeatureEnclaves); !errors.Is(err, ErrAuthFeatureUnsupported) {
		t.Fatalf("a release without the feature took the base: %v", err)
	}
}

// One network that turned enclaves on, with every rule family of ENC-M14-03 taken and refused: a bit-3 admission, an
// admission under its claimed tag by another member, a SponsorSet naming the incarnation, the indexer enclave's
// admission and designation, a second designation, the incarnation's ssh host key and its sshsig key. Every reader
// this build ships judges each entry alike and holds the same rows, the claim, the designation and the key among them.
func TestEnclaveRulesAgreeAcrossShippedReaders(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("audited enclave")
	incarnation := net.incarnation("audited incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	other, otherDevice := net.consentedMember("audited other member")
	net.mustRefuse(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(net.incarnation("audited under a claim"), other, enclaveId), ErrConfigAuthority)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SPONSOR_SET,
		&protocol.SponsorSet{Header: net.header(), SidecarId: incarnation.sidecarId.Bytes(), SponsorMemberId: other.Bytes()}, ErrConfigRule)

	indexerId := testConfigId("audited indexer enclave")
	indexer := net.incarnation("audited indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, indexerId))
	designation := func(enclaveId Id) *protocol.IndexerSet {
		return &protocol.IndexerSet{
			Header: net.header(), EnclaveId: enclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
			SealedServices: []byte("synthetic indexer services"),
		}
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designation(indexerId))
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designation(testConfigId("a second indexer enclave")), ErrConfigRule)

	sshKey := func(label string, purpose bridge.KeyPurpose) *protocol.KeyRegister {
		return &protocol.KeyRegister{
			Header: net.header(), MemberId: net.member.Bytes(), KeyId: testConfigId(label).Bytes(), Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519,
			PublicKey: testConfigDeviceKey(label).Public().(ed25519.PublicKey), Purpose: purpose, NotAfter: net.timeMs + 24*60*60*1000,
		}
	}
	net.mustPost(incarnation, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("audited host key", bridge.KeyPurpose_KEY_PURPOSE_SSH))
	net.mustRefuse(incarnation, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("audited sshsig key", bridge.KeyPurpose_KEY_PURPOSE_SSHSIG), ErrConfigAuthority)

	// the tail before the fold, which every reader re-applies keeping each verdict
	tailEnd := net.n
	if verdict := net.fold(net.owner, tailEnd, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the fold: %v", verdict.Refusal)
	}

	// a second device's full replay, entry by entry
	replay, err := NewConfigLog(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	replayed := []ConfigVerdict{}
	for _, entryBytes := range net.entries {
		verdict, err := replay.Apply(entryBytes, net.source)
		if err != nil {
			t.Fatal(err)
		}
		replayed = append(replayed, verdict)
	}
	// a gate's rows-only log from genesis, as AclGateCache and api's sequencer run it
	gate, err := NewConfigLogRowsOnly(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	gated, err := gate.ApplyRun(net.entries, net.rowsOnlySource())
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []struct {
		name     string
		verdicts []ConfigVerdict
	}{
		{name: "the replay", verdicts: replayed},
		{name: "the gate", verdicts: gated},
	} {
		if len(run.verdicts) != len(net.entries) {
			t.Fatalf("%s judged %d of %d entries", run.name, len(run.verdicts), len(net.entries))
		}
		for i, verdict := range run.verdicts {
			position := uint64(i + 1)
			if want := net.verdicts[position]; verdict.tailBits() != want.tailBits() || (verdict.Refusal == nil) != (want.Refusal == nil) {
				t.Errorf("%s at %d: %v, the device's %v", run.name, position, verdict.Refusal, want.Refusal)
			}
		}
	}
	// a gate's cold restore from the folded base, its tail read from rows alone
	restored, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), net.log.Retained(), net.rowsOnlySource(), nil)
	if err != nil {
		t.Fatal(err)
	}

	want := testConfigRowsBytes(t, net.log.State())
	for _, reader := range []struct {
		name string
		log  *ConfigLog
	}{
		{name: "the device", log: net.log},
		{name: "the replay", log: replay},
		{name: "the gate", log: gate},
		{name: "the cold restore", log: restored},
	} {
		state := reader.log.State()
		if !bytes.Equal(testConfigRowsBytes(t, state), want) || state.Pin().GetVersion() != net.n || !state.AuthFeatureOn(AuthFeatureEnclaves) {
			t.Errorf("%s holds other rows or another position", reader.name)
			continue
		}
		if claim := state.EnclaveTagClaim(EnclaveIdTagAtom(enclaveId)); claim == nil || !bytes.Equal(claim.GetMemberId(), net.member.Bytes()) {
			t.Errorf("%s reads the claim as %v", reader.name, claim)
		}
		if row := state.SidecarRow(incarnation.sidecarId); row == nil || !configRowEnclave(row) || !bytes.Equal(row.GetSponsor(), net.member.Bytes()) {
			t.Errorf("%s reads the incarnation's row as %v", reader.name, row)
		}
		resolved, ok := state.EnclaveIndexer(state.TimeMs(), 24*time.Hour, nil)
		if !ok || resolved.EnclaveId != indexerId || !resolved.HasRunning || resolved.Running != indexer.sidecarId {
			t.Errorf("%s resolves the designation as %+v, %v", reader.name, resolved, ok)
		}
		if slices.ContainsFunc(state.Indexers(), func(designated ConfigIndexer) bool { return designated.SidecarId == (Id{}) }) {
			t.Errorf("%s lists the enclave designation as a sidecar's", reader.name)
		}
		if key := state.RegisteredKey(testConfigId("audited host key").Bytes()); key == nil || key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH ||
			!bytes.Equal(key.GetSigner(), incarnation.sidecarId.Bytes()) {
			t.Errorf("%s reads the host key as %v", reader.name, key)
		}
		if state.RegisteredKey(testConfigId("audited sshsig key").Bytes()) != nil {
			t.Errorf("%s holds the refused sshsig key", reader.name)
		}
		if keys := state.LiveMemberKeys(net.member, bridge.KeyPurpose_KEY_PURPOSE_SSHSIG); 0 < len(keys) {
			t.Errorf("%s reads %d sshsig keys for the sponsor", reader.name, len(keys))
		}
	}
}

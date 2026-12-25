package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"
	"testing/iotest"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Read a legacy document with a mixed wire order, repeated object fields,
// short numeric arrays and additive metadata. Only the final values count.
func TestConfigClientStoreLegacyJSONMatchesTypedDecoder(t *testing.T) {
	raw := fmt.Sprintf(`{
      "version":1, "network_id":"%s", "PIN":{"n":7}, "entries":["AQID", [4,5,6]],
      "rows":[[10,11,12]], "signed_genesis":"CAkK", "entries":[[9]], "v2":{"extra":[{},1e+2]},
      "pin":{"chain":"AgME"}, "signed_genesis":[null,5,null],
      "verified_heads":[{"config_head_sha256":"Aw==","config_version":9,"recovery_known":true,
        "recovery":[{"member_id":"%s","body":"CQgH","at":4,"type":37},null],
        "settings":"AQI=","versioning_rules":"AwQ=","records_known":true,
        "versioning_rules_record_sha256":"CQ==","settings_record_sha256":"Bw==",
        "bridge_block_record_sha256":"BQ==","policy_sha256":"Cg==","bridge_admin_sha256":"Cw=="},null],
      "verified_heads":[{"recovery":[{"body":[1,null]}]},null],
      "entries":[[null,8,null],[7,null]],"auth_features":4294967295,
      "left_out":[{"record":"service_settings","config_version":3,"left_out_version":4,"signer_id":"%s","member_id":"%s"},null],
      "decided":[{"statement_id":"vA==","signed_type":4101,"n":3,"signer_id":"%s","signer_member_id":"%s","sidecar_id":"%s","member_id":"%s",
        "took":true,"base_n":4,"base_signer_id":"%s","base_signer_member_id":"%s"},null],
      "refused_base":{"n":5,"chain":"vA=="}, "refused_base":{"signer_id":"%s","reason":"YmFzZTogcm93cw=="},
      "held":{"n":6,"chain":"vA==","features":2,"word":true,"reason":"AQI=","later":[1]},
      "held":{"through":9,"through_chain":"vQ==","removals":[{"member_id":"%s","n":7,"time_ms":8},{"sidecar_id":"%s","n":9,"reason":1,"parked":true},null]}
    }`, NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId())
	want := &configClientDocument{}
	if err := json.Unmarshal([]byte(raw), want); err != nil {
		t.Fatal(err)
	}
	store := newTestConfigClientStore()
	source := &configClientStoredLog{localConfigProjection: newLocalConfigProjection(store, configClientDocumentMaxByteCount)}
	defer source.close()
	got, err := source.readDocument(iotest.OneByteReader(bytes.NewBufferString(raw)))
	if err != nil {
		t.Fatal(err)
	}
	got.SignedGenesis, err = source.valueBytes(source.genesis)
	if err != nil {
		t.Fatal(err)
	}
	values := func(list configProjectionSpan) [][]byte {
		var result [][]byte
		for i := range int(list.size / configProjectionSpanByteCount) {
			span, err := source.span(list, i)
			if err != nil {
				t.Fatal(err)
			}
			data, err := source.valueBytes(span)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, data)
		}
		return result
	}
	got.Entries, got.Rows = values(source.entries), values(source.localConfigProjection.rows)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("authlog changed decoded fields, got %+v, want %+v", got, want)
	}
}

// A complete-looking prefix cannot install any head or floor until the
// enclosing stream authenticates its end. Scratch from every refusal goes.
func TestConfigClientStoreIncompleteDocumentKeepsNoAuthority(t *testing.T) {
	net := newTestConfigNet(t)
	store := newTestConfigClientStore()
	head := sha256.Sum256([]byte("synthetic verified head"))
	doc := &configClientDocument{
		Version: 1, NetworkId: net.networkId, SignedGenesis: net.signedGenesis,
		Pin:           &sidecarConfigPinReply{N: net.n, Chain: net.chain[:]},
		VerifiedHeads: []*configClientHeadRecord{{ConfigHeadSha256: head[:], ConfigVersion: 1, RecordsKnown: true}},
		Rows:          [][]byte{make([]byte, blobChunkByteCount+1)},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{``, `}{`, `,"entries":["AA==="]}`, `,"auth_features":4294967296}`, `,"signed_genesis":"AQ=="}`, `,"verified_heads":[{"recovery":[{"type":2147483648}]}]}`} {
		store.files[configClientFileName] = append(bytes.Clone(data[:len(data)-1]), suffix...)
		client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Store: store}, verifiedHeads: map[[sha256.Size]byte]*configVerifiedHead{}}
		if err := client.restoreFromStore(); !errors.Is(err, errConfigClientDocument) || client.floorPin() != nil || len(client.verifiedHeads) != 0 {
			t.Fatalf("suffix %q installed authority or changed the refusal: %v", suffix, err)
		}
		if len(store.files) != 1 {
			t.Fatalf("left scratch after suffix %q", suffix)
		}
	}
	source := &configClientStoredLog{localConfigProjection: newLocalConfigProjection(store, configClientDocumentMaxByteCount)}
	defer source.close()
	failedSeal := errors.New("terminal seal refused")
	if got, err := source.readDocument(io.MultiReader(bytes.NewReader(data), iotest.ErrReader(failedSeal))); got != nil || !errors.Is(err, failedSeal) {
		t.Fatalf("an unauthenticated prefix supplied a document: %v", err)
	}
}

// A failed scratch write must not turn a restart into a fresh start without
// its pin. The next construction can still read the unchanged durable file.
func TestConfigClientStoreScratchFailureDoesNotLosePin(t *testing.T) {
	net := newTestConfigNet(t)
	store := newTestConfigClientStore()
	doc := &configClientDocument{
		Version: 1, NetworkId: net.networkId, SignedGenesis: net.signedGenesis,
		Pin:  &sidecarConfigPinReply{N: net.n, Chain: net.chain[:]},
		Rows: [][]byte{make([]byte, blobChunkByteCount+1)},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	store.files[configClientFileName] = data
	store.failCommitCount = 1
	args := &ConfigClientArgs{NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Store: store, Projection: newTestConfigProjection(net)}
	client, err := NewConfigClient(t.Context(), args)
	if client != nil {
		client.Close()
		t.Fatal("a scratch failure started the follower without its pin")
	}
	if !errors.Is(err, errConfigClientScratch) || len(store.files) != 1 || !bytes.Equal(store.files[configClientFileName], data) {
		t.Fatalf("scratch failure changed the durable file or returned a different error: %v", err)
	}
	retry := &ConfigClient{args: args}
	if err := retry.restoreFromStore(); err != nil || !proto.Equal(retry.floorPin(), net.log.Pin()) || len(store.files) != 1 {
		t.Fatalf("the next restart lost its pin or left scratch: %v", err)
	}
}

// A run starting at genesis still preflights the whole chain and every
// base's rows. A valid file keeps its pin even if the run cannot stand.
func TestConfigClientStoreGenesisRunPreflight(t *testing.T) {
	net := newTestConfigNet(t)
	net.admitMember(net.owner, testConfigId("restart member"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 2)
	retained := net.log.Retained()
	if len(retained.Entries) != 3 || len(retained.Rows) != 2 {
		t.Fatal("expected two distinct retained bases")
	}
	for _, problem := range []string{"withheld", "broken link", "below floor", "wrong pin", "complete"} {
		doc := &configClientDocument{
			Version: 1, NetworkId: net.networkId, SignedGenesis: retained.SignedGenesis,
			Pin:     &sidecarConfigPinReply{N: net.n, Chain: bytes.Clone(net.chain[:])},
			Entries: append([][]byte(nil), retained.Entries...),
		}
		for hash, rows := range retained.Rows {
			if problem == "withheld" && bytes.Equal(hash[:], net.log.State().Base().GetRowsSha256()) {
				continue
			}
			doc.Rows = append(doc.Rows, rows)
		}
		var refusal error
		switch problem {
		case "withheld":
			refusal = ErrConfigRowsUnavailable
		case "broken link":
			doc.Entries[2] = doc.Entries[1]
			refusal = ErrConfigRunRefused
		case "below floor":
			doc.Pin.N++
			refusal = ErrConfigBelowPin
		case "wrong pin":
			doc.Pin.Chain[0] ^= 1
			refusal = ErrConfigRunRefused
		}
		store := newTestConfigClientStore()
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		store.files[configClientFileName] = data
		joiner := newTestConfigJoiner(false)
		client := &ConfigClient{args: &ConfigClientArgs{
			NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Store: store, Joiner: joiner,
		}, logSettings: testConfigLogSettings()}
		err = client.restoreFromStore()
		pin := &bridge.AuthPin{Version: doc.Pin.N, Chain: doc.Pin.Chain}
		if !errors.Is(err, refusal) || !proto.Equal(client.floorPin(), pin) || client.configLog.Load() != nil || len(store.files) != 1 {
			t.Fatalf("%s: changed the refusal, floor or confirmation: %v", problem, err)
		}
		states, _ := joiner.handedStates()
		log := client.unconfirmed.Load()
		if refusal == nil {
			if log == nil || !proto.Equal(log.Pin(), pin) || len(states) != 1 || !proto.Equal(states[0].Pin(), pin) {
				t.Fatal("the complete run failed to restore its unconfirmed pin")
			}
		} else if log != nil || len(states) != 0 {
			t.Fatalf("%s: a partial run reached the joiner", problem)
		}
	}
}

// The previous decoder uses Unicode simple folding for ASCII field tags.
// A restart must retain a sealed version 1 document's pin even when the
// longest fields contain multibyte equivalents, in escaped or literal form.
func TestConfigClientStoreLegacyUnicodeFieldNamesKeepFloor(t *testing.T) {
	net := newTestConfigNet(t)
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, net.networkId)
	store := storeOf(t, instance, net.networkId, "authlog")
	headHash := sha256.Sum256([]byte("synthetic config head"))
	recordHash := sha256.Sum256([]byte("synthetic versioning rules"))
	baseChain := sha256.Sum256([]byte("synthetic base"))
	policyHash := sha256.Sum256([]byte("synthetic head files"))
	doc := &configClientDocument{
		Version:       configClientDocumentVersion,
		NetworkId:     net.networkId,
		SignedGenesis: net.signedGenesis,
		Pin:           &sidecarConfigPinReply{N: net.n, Chain: net.chain[:]},
		Entries:       [][]byte{},
		VerifiedHeads: []*configClientHeadRecord{{
			ConfigHeadSha256:            headHash[:],
			ConfigVersion:               1,
			VersioningRulesRecordSha256: recordHash[:],
			RecordsKnown:                true,
			BaseChain:                   baseChain[:],
			PolicySha256:                policyHash[:],
			BridgeAdminSha256:           policyHash[:],
		}},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, alternate := range []struct{ key, spelling string }{
		{key: "version", spelling: "ver\u017fion"},
		{key: "signed_genesis", spelling: `\u017figned_gene\u017fi\u017f`},
		{key: "network_id", spelling: `networ\u212a_id`},
		{key: "verified_heads", spelling: "verified_head\u017f"},
		{key: "config_head_sha256", spelling: `config_head_\u017fha256`},
		{key: "records_known", spelling: `record\u017f_\u212anown`},
		{key: "versioning_rules_record_sha256", spelling: "ver\u017fioning_rule\u017f_record_\u017fha256"},
		// A dotted capital I lowercases to i but does not fold to it.
		// A later unknown member must not clear the real pin.
		{key: "pin", spelling: "pin"},
	} {
		raw := bytes.Replace(data, []byte(`"`+alternate.key+`"`), []byte(`"`+alternate.spelling+`"`), 1)
		if alternate.key == "pin" {
			raw = append(raw[:len(raw)-1], `,"p\u0130n":null}`...)
		}
		legacy := &configClientDocument{}
		if err := json.Unmarshal(raw, legacy); err != nil || !reflect.DeepEqual(legacy, doc) {
			t.Fatalf("invalid legacy fixture for %s: %v", alternate.key, err)
		}
		writeStoreFile(t, store, configClientFileName, raw)
		client := &ConfigClient{
			args:          &ConfigClientArgs{NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Store: store},
			verifiedHeads: map[[sha256.Size]byte]*configVerifiedHead{},
		}
		if err := client.restoreFromStore(); err != nil || !proto.Equal(client.floorPin(), net.log.Pin()) {
			t.Fatalf("legacy %s lost its restart pin: %v", alternate.key, err)
		}
		known := client.verifiedHead(headHash[:], 1, baseChain)
		if known == nil || !bytes.Equal(known.versioningRulesRecordSha256, recordHash[:]) {
			t.Fatalf("legacy %s lost its remembered head or record", alternate.key)
		}
	}
}

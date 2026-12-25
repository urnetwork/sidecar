// DESIGN-DETAILS 5.6's reader tests on the test network: a base carries its tail's verdicts, which a reader present at
// the tail compares with its own and a new device takes, so both reach one S(b); the fold rule and the tail cap; the
// replay ring carried in rows; a fold's BASE records and the chain recomputed through them; and re-application
// recomputing what effects derive on the rebuilt rows, an acl statement's from its body's verdict and those rows alone
// (QD-954): a Suspend past a moved tag owner, a stale Unsuspend, a k-of-n Suspend a cosign completes in the tail, and a
// GrantActivate whose requests rule a head deleted or whose check a reader could not pass.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// These synthetic signed bytes were made before AclRows and ServiceSettings named field 12 (QD-1587), and their
// old_generated_* encodings are that reader's. Since QD-1801 named both (implicit_admission_tag_ids and
// implicit_tag_inventory_sha256), a reader takes every length-delimited occurrence of field 12 as the field, keeps an
// occurrence of another wire type and every foreign field unknown, and still keeps the signed bytes exactly.
//
//go:embed testdata/config/rows/implicit_tag_legacy_wire.json
var testConfigLegacyAclWireJson []byte

// Hex bytes in the signed legacy fixture.
type testConfigLegacyWireBytes []byte

// Reads the fixture's hex without normalizing any protobuf bytes.
func (self *testConfigLegacyWireBytes) UnmarshalJSON(encoded []byte) error {
	var value string
	if err := json.Unmarshal(encoded, &value); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return err
	}
	*self = decoded
	return nil
}

// A signed base and the exact bytes its header covers.
type testConfigLegacyWireBase struct {
	Acl        testConfigLegacyWireBytes `json:"acl_hex"`
	Rows       testConfigLegacyWireBytes `json:"projection_rows_hex"`
	RowsSha256 testConfigLegacyWireBytes `json:"projection_rows_sha256"`
	Entry      testConfigLegacyWireBytes `json:"entry_hex"`
	Chain      testConfigLegacyWireBytes `json:"chain_sha256"`
}

// The signed synthetic cases and their old generated protobuf encodings.
type testConfigLegacyAclWire struct {
	PublicKey testConfigLegacyWireBytes `json:"public_key_hex"`
	TagId     testConfigLegacyWireBytes `json:"ordinary_tag_id_hex"`
	Genesis   struct {
		Envelope testConfigLegacyWireBytes `json:"envelope_hex"`
	} `json:"genesis"`
	Wire struct {
		Encounter []struct {
			Name string                    `json:"name"`
			Hex  testConfigLegacyWireBytes `json:"hex"`
		} `json:"original_encounter_order"`
		Unknown   testConfigLegacyWireBytes `json:"old_generated_unknown_hex"`
		Encoded   testConfigLegacyWireBytes `json:"old_generated_deterministic_hex"`
		Truncated testConfigLegacyWireBytes `json:"truncated_acl_refused_hex"`
		NestedVia testConfigLegacyWireBytes `json:"nested_via_wire_control_acl_hex"`
	} `json:"wire"`
	Legacy        testConfigLegacyWireBase `json:"held_legacy_base"`
	WithMarker    testConfigLegacyWireBase `json:"flagged_with_marker_hold"`
	WithoutMarker testConfigLegacyWireBase `json:"flagged_empty_marker_hold"`
	Settings      struct {
		Body     testConfigLegacyWireBytes `json:"body_hex"`
		Envelope testConfigLegacyWireBytes `json:"envelope_hex"`
		Sha256   testConfigLegacyWireBytes `json:"envelope_sha256"`
		Unknown  testConfigLegacyWireBytes `json:"old_generated_unknown_hex"`
		Encoded  testConfigLegacyWireBytes `json:"old_generated_deterministic_hex"`
	} `json:"sealed_service_settings_legacy_bytes"`
}

// What a reader that names field 12 keeps of the legacy ACL bytes: the length-delimited occurrences of field 12 as the
// list, in encounter order, and the rest of the opaque fields as unknown, a field 12 of another wire type among them.
func (self *testConfigLegacyAclWire) namedField12(t *testing.T) ([][]byte, []byte) {
	t.Helper()
	listed, unknown := [][]byte{}, []byte{}
	for _, field := range self.Wire.Encounter {
		number, wireType, length := protowire.ConsumeTag(field.Hex)
		if length < 0 {
			t.Fatalf("%s: %v", field.Name, protowire.ParseError(length))
		}
		switch {
		case number == 12 && wireType == protowire.BytesType:
			value, n := protowire.ConsumeBytes(field.Hex[length:])
			if n < 0 {
				t.Fatalf("%s: %v", field.Name, protowire.ParseError(n))
			}
			listed = append(listed, bytes.Clone(value))
		case number == 10:
			// evidence_default, a known field
		default:
			unknown = append(unknown, field.Hex...)
		}
	}
	return listed, unknown
}

// Reads the same signed fixture independently for each test.
func testLoadConfigLegacyAclWire(t *testing.T) *testConfigLegacyAclWire {
	t.Helper()
	vector := &testConfigLegacyAclWire{}
	if err := json.Unmarshal(testConfigLegacyAclWireJson, vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

// Authenticates the raw fixture and serves its rows without re-encoding them.
func (self *testConfigLegacyWireBase) verifyAndServe(t *testing.T, key []byte, previous *bridge.ProjectionHeader, source *testConfigRowsSource) (*bridge.AuthEntry, *bridge.ProjectionHeader) {
	t.Helper()
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(self.Entry, entry); err != nil {
		t.Fatal(err)
	}
	header, err := bridge.VerifyBaseKeyless(entry, key, self.Rows, previous)
	if err != nil {
		t.Fatal(err)
	}
	rowsSha256 := sha256.Sum256(self.Rows)
	if !bytes.Equal(self.RowsSha256, rowsSha256[:]) {
		t.Fatalf("rows digest %x, want %x", rowsSha256, self.RowsSha256)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil || !bytes.Equal(chain[:], self.Chain) {
		t.Fatalf("base %d chain %x, want %x: %v", entry.GetN(), chain, self.Chain, err)
	}
	source.rows[rowsSha256] = self.Rows
	return entry, header
}

// A keyless reader keeps the authenticated bytes, and reads the legacy field 12 occurrences as the named list, the rest
// kept opaque. With implicit_tag_owners off at this base, the list admits nothing (TestConfigOpaqueTagFieldDeniesOrdinaryAdmission).
func TestConfigSignedLegacyAclField12Preserved(t *testing.T) {
	vector := testLoadConfigLegacyAclWire(t)
	source := newTestConfigRowsSource()
	entry, header := vector.Legacy.verifyAndServe(t, vector.PublicKey, nil, source)
	log, err := NewConfigLogRowsOnly(testConfigLogSettings(), vector.Genesis.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if verdict, err := log.Apply(vector.Legacy.Entry, source); err != nil || !verdict.Accepted() {
		t.Fatalf("legacy base: %v, %v", verdict.Refusal, err)
	}
	state := log.State()
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(vector.Legacy.Rows, rows); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rows.GetAcl(), vector.Legacy.Acl) || bytes.Equal(rows.GetAcl(), vector.Wire.Encoded) {
		t.Fatal("fixture no longer distinguishes the signed ACL bytes from a re-encoding")
	}
	listed, unknown := vector.namedField12(t)
	if got := state.aclRows.ProtoReflect().GetUnknown(); !bytes.Equal(got, unknown) {
		t.Fatalf("loaded unknown fields %x, want %x", got, unknown)
	}
	if got := state.aclRows.GetImplicitAdmissionTagIds(); len(got) != len(listed) || len(listed) != 4 ||
		!slices.EqualFunc(got, listed, bytes.Equal) {
		t.Fatalf("the named field 12 holds %x, want %x", got, listed)
	}
	encoded := testConfigMarshal(t, state.aclRows)
	if got := state.Rows().GetAcl(); !bytes.Equal(got, encoded) || bytes.Equal(got, vector.Wire.Encoded) {
		t.Fatalf("state ACL %x, want %x", got, encoded)
	}
	folded, err := log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: header.GetFoldedThrough()})
	if err != nil {
		t.Fatal(err)
	}
	if got := testConfigMarshal(t, folded.AclStatements); !bytes.Equal(got, encoded) {
		t.Fatalf("same-fold ACL %x, want %x", got, encoded)
	}
	retained := log.Retained()
	rowsSha256 := sha256.Sum256(vector.Legacy.Rows)
	if len(retained.Entries) != 1 || !bytes.Equal(retained.Entries[0], vector.Legacy.Entry) ||
		!bytes.Equal(retained.Rows[rowsSha256], vector.Legacy.Rows) {
		t.Fatal("retention changed the original signed entry or rows")
	}
	restored, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), retained, source, state.Pin())
	if err != nil {
		t.Fatal(err)
	}
	if pin := restored.State().Pin(); pin.GetVersion() != entry.GetN() || !bytes.Equal(pin.GetChain(), vector.Legacy.Chain) {
		t.Fatalf("restored pin %v", pin)
	}
	if got := restored.State().Rows().GetAcl(); !bytes.Equal(got, encoded) {
		t.Fatalf("restored ACL %x, want %x", got, encoded)
	}
	nested := &protocol.AclRows{}
	if err := proto.Unmarshal(vector.Wire.NestedVia, nested); err != nil {
		t.Fatal(err)
	}
	rules := nested.GetRules()
	if len(rules) != 1 || len(rules[0].GetVia()) != 1 || !bytes.Equal(rules[0].GetVia()[0].GetAtom(), vector.TagId) {
		t.Fatal("nested field 12 did not decode as AclRule.via")
	}
	if err := proto.Unmarshal(vector.Wire.Truncated, &protocol.AclRows{}); err == nil {
		t.Fatal("a truncated legacy field decoded")
	}
}

// A reader lacking bit 16, as one that predates implicit_tag_owners (QD-1801) does, holds at a signed base before it
// opens that candidate's head or builds the ACL.
func TestConfigSignedBit16Held(t *testing.T) {
	const required = AuthFeature(16)
	testConfigWithoutAuthFeature(t, required)
	if AuthFeaturesImplemented()&required != 0 {
		t.Fatalf("fixture requires a reader lacking %s", required)
	}
	vector := testLoadConfigLegacyAclWire(t)
	for _, test := range []struct {
		name string
		base *testConfigLegacyWireBase
	}{
		{name: "with field 12", base: &vector.WithMarker},
		{name: "without field 12", base: &vector.WithoutMarker},
	} {
		t.Log(test.name)
		source := newTestConfigRowsSource()
		_, previous := vector.Legacy.verifyAndServe(t, vector.PublicKey, nil, source)
		entry, _ := test.base.verifyAndServe(t, vector.PublicKey, previous, source)
		if features, err := configRowsAuthFeatures(test.base.Rows); err != nil || features != required {
			t.Fatalf("signed candidate mask %d: %v", features, err)
		}
		gate, err := NewConfigLogRowsOnly(testConfigLogSettings(), vector.Genesis.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		full, err := NewConfigLog(testConfigLogSettings(), vector.Genesis.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		for _, log := range []*ConfigLog{gate, full} {
			if verdict, err := log.Apply(vector.Legacy.Entry, source); err != nil || !verdict.Accepted() {
				t.Fatalf("legacy base, rows only %t: %v, %v", log.RowsOnly(), verdict.Refusal, err)
			}
		}
		if len(source.checks) != 1 || source.checks[0].Header.GetVersion() != previous.GetVersion() {
			t.Fatal("the full reader did not check the preceding head")
		}
		retained := gate.Retained()
		retained.Entries = append(retained.Entries, test.base.Entry)
		retained.Rows[sha256.Sum256(test.base.Rows)] = test.base.Rows
		priorGate := gate.State()
		if err := gate.CheckBase(entry.GetBody(), test.base.Rows, entry.GetTimeMs()); !errors.Is(err, ErrAuthFeatureUnsupported) {
			t.Fatalf("api precheck: %v", err)
		}
		if gate.State() != priorGate || gate.Fork() != nil {
			t.Fatal("api precheck changed the held state")
		}
		assertHold := func(label string, err error) {
			t.Helper()
			hold := &ConfigForkError{}
			if !errors.Is(err, ErrConfigUpgradeRequired) || errors.Is(err, ErrConfigFork) || !errors.As(err, &hold) ||
				hold.UpgradeRequired != required || hold.N != entry.GetN() || !bytes.Equal(hold.RemoteChain[:], test.base.Chain) ||
				!bytes.Equal(hold.Entry, test.base.Entry) {
				t.Fatalf("%s: %v", label, err)
			}
		}
		for _, log := range []*ConfigLog{gate, full} {
			prior := log.State()
			priorPin := prior.Pin()
			_, err := log.Apply(test.base.Entry, source)
			label := "moving full reader"
			if log.RowsOnly() {
				label = "moving keyless reader"
			}
			assertHold(label, err)
			if log.State() != prior || !proto.Equal(log.Pin(), priorPin) {
				t.Fatalf("%s published a candidate state", label)
			}
		}
		_, err = RestoreConfigLog(testConfigLogSettings(), retained, source)
		assertHold("cold full reader", err)
		_, err = RestoreConfigLogRowsOnly(testConfigLogSettings(), retained, source, priorGate.Pin())
		assertHold("cold keyless reader", err)
		if len(source.checks) != 1 {
			t.Fatal("an unsupported base reached the full head check")
		}
	}
}

// This build's registrations without feature until the test ends: a reader that predates it.
func testConfigWithoutAuthFeature(t *testing.T, feature AuthFeature) {
	t.Helper()
	saved := authFeatureRegistrations
	t.Cleanup(func() {
		authFeatureRegistrations = saved
	})
	authFeatureRegistrations = slices.DeleteFunc(slices.Clone(saved), func(registration *authFeatureRegistration) bool {
		return registration.feature == feature
	})
}

// A reader implementing bit 16 applies the same signed flagged base its predecessor held at, its list read from the
// rows as signed: the keyless gate api runs takes the base whose rows name the ordinary tag, and the one whose rows
// list nothing.
func TestConfigSignedBit16AppliedByAReaderImplementingIt(t *testing.T) {
	if AuthFeaturesImplemented()&AuthFeatureImplicitTagOwners == 0 {
		t.Fatal("this build does not implement implicit_tag_owners")
	}
	vector := testLoadConfigLegacyAclWire(t)
	for _, test := range []struct {
		name   string
		base   *testConfigLegacyWireBase
		listed int
	}{
		{name: "with field 12", base: &vector.WithMarker, listed: 1},
		{name: "without field 12", base: &vector.WithoutMarker},
	} {
		source := newTestConfigRowsSource()
		_, previous := vector.Legacy.verifyAndServe(t, vector.PublicKey, nil, source)
		test.base.verifyAndServe(t, vector.PublicKey, previous, source)
		gate, err := NewConfigLogRowsOnly(testConfigLogSettings(), vector.Genesis.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		if verdict, err := gate.Apply(vector.Legacy.Entry, source); err != nil || !verdict.Accepted() {
			t.Fatalf("%s: legacy base: %v, %v", test.name, verdict.Refusal, err)
		}
		if verdict, err := gate.Apply(test.base.Entry, source); err != nil || !verdict.Accepted() {
			t.Fatalf("%s: the flagged base: %v, %v", test.name, verdict.Refusal, err)
		}
		state := gate.State()
		if !state.AuthFeatureOn(AuthFeatureImplicitTagOwners) || gate.Fork() != nil {
			t.Fatalf("%s: the flagged base did not turn the feature on", test.name)
		}
		listed := state.aclRows.GetImplicitAdmissionTagIds()
		if len(listed) != test.listed || (test.listed == 1 && !bytes.Equal(listed[0], vector.TagId)) {
			t.Fatalf("%s: listed %x", test.name, listed)
		}
	}
}

// Loads the already signed cold-start inputs and checks their signatures under the verified genesis key.
func (self *testConfigLegacyAclWire) coldRetained(t *testing.T, withMarker bool) (*ConfigRetained, Id) {
	t.Helper()
	genesis, err := configParseGenesis(self.Genesis.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	key := genesis.GetOwnerIdentityPublicKey()
	source := newTestConfigRowsSource()
	_, previous := self.Legacy.verifyAndServe(t, key, nil, source)
	retained := &ConfigRetained{SignedGenesis: self.Genesis.Envelope, Entries: [][]byte{self.Legacy.Entry}, Rows: source.rows}
	if withMarker {
		self.WithMarker.verifyAndServe(t, key, previous, source)
		retained.Entries = append(retained.Entries, self.WithMarker.Entry)
	}
	networkId, _ := IdFromBytes(genesis.GetNetworkId())
	return retained, networkId
}

// Changes only the opaque ID in the flagged rows, keeping the original length and feature field.
func testConfigColdRowsWrongDigest(t *testing.T, vector *testConfigLegacyAclWire) []byte {
	t.Helper()
	rows := bytes.Clone(vector.WithMarker.Rows)
	offset := bytes.Index(rows, vector.TagId)
	if offset < 0 || len(vector.TagId) == 0 {
		t.Fatal("flagged rows lack their opaque tag ID")
	}
	rows[offset] ^= 1
	return rows
}

// Checks the exact cold refusal in both reader roles.
func testConfigColdRowsRefused(t *testing.T, label string, retained *ConfigRetained, source ConfigRowsSource, want error, reason string) {
	t.Helper()
	for _, rowsOnly := range []bool{false, true} {
		settings := testConfigLogSettings()
		var log *ConfigLog
		var err error
		if rowsOnly {
			log, err = RestoreConfigLogRowsOnly(settings, retained, source, nil)
		} else {
			log, err = RestoreConfigLog(settings, retained, source)
		}
		if log != nil || !errors.Is(err, ErrConfigFork) || !errors.Is(err, want) ||
			errors.Is(err, ErrConfigUpgradeRequired) || !strings.Contains(err.Error(), reason) {
			t.Fatalf("%s, rows-only %t: got %v, want %v (%s) and no restored log", label, rowsOnly, err, want, reason)
		}
	}
}

// Inconsistent or oversized rows are refused before their feature mask is used.
func TestConfigColdBaseChecksProjectionBytesBeforeFeatures(t *testing.T) {
	const limit = 4 * 1024 * 1024
	vector := testLoadConfigLegacyAclWire(t)
	retained, _ := vector.coldRetained(t, true)
	expected := [sha256.Size]byte(vector.WithMarker.RowsSha256)
	wrongDigest := testConfigColdRowsWrongDigest(t, vector)
	wrongCount := vector.WithoutMarker.Rows
	if len(wrongDigest) != len(vector.WithMarker.Rows) || sha256.Sum256(wrongDigest) == expected ||
		len(wrongCount) == len(vector.WithMarker.Rows) {
		t.Fatal("the substituted rows do not distinguish the digest and count checks")
	}
	for _, rows := range [][]byte{wrongDigest, wrongCount} {
		if err := proto.Unmarshal(rows, &bridge.ProjectionRows{}); err != nil {
			t.Fatal(err)
		}
		if feature, err := configRowsAuthFeatures(rows); err != nil || feature != AuthFeature(16) {
			t.Fatalf("substituted rows must still report the unsupported feature: %s, %v", feature, err)
		}
	}
	oversized := make([]byte, limit+1)
	source := newTestConfigRowsSource()
	for _, test := range []struct {
		label  string
		rows   []byte
		reason string
	}{
		{label: "wrong digest", rows: wrongDigest, reason: "rows do not hash to rows_sha256"},
		{label: "wrong count", rows: wrongCount, reason: "do not match rows_byte_count"},
		{label: "above the cap", rows: oversized, reason: "exceed the 4194304-byte limit"},
		{label: "at the cap", rows: oversized[:limit], reason: "do not match rows_byte_count"},
	} {
		retained.Rows[expected] = test.rows
		testConfigColdRowsRefused(t, test.label, retained, source, bridge.ErrBaseRefused, test.reason)
	}
	if len(source.checks) != 0 {
		t.Fatal("invalid rows reached the full head checker")
	}
}

// A fallback rows provider that can reuse its lookup or result buffers around callbacks.
type testConfigColdRowsSource struct {
	*testConfigRowsSource
	read        func(Id, []byte) ([]byte, error)
	beforeCheck func()
}

// Returns the configured fallback response without copying it.
func (self *testConfigColdRowsSource) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	return self.read(networkId, rowsSha256)
}

// Runs the provider's callback before recording what the full reader presented for checking.
func (self *testConfigColdRowsSource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	if self.beforeCheck != nil {
		self.beforeCheck()
	}
	return self.testConfigRowsSource.CheckHead(check)
}

// The fallback provider can reuse its lookup buffer without changing the signed digest the reader checks.
func TestConfigColdBaseIsolatesProjectionSourceLookup(t *testing.T) {
	vector := testLoadConfigLegacyAclWire(t)
	retained, networkId := vector.coldRetained(t, true)
	delete(retained.Rows, [sha256.Size]byte(vector.WithMarker.RowsSha256))
	wrongRows := testConfigColdRowsWrongDigest(t, vector)
	wrongDigest := sha256.Sum256(wrongRows)
	var unavailable error
	calls := 0
	source := &testConfigColdRowsSource{
		testConfigRowsSource: newTestConfigRowsSource(),
		read: func(network Id, lookup []byte) ([]byte, error) {
			calls += 1
			if network != networkId || !bytes.Equal(lookup, vector.WithMarker.RowsSha256) {
				t.Fatal("the fallback did not receive the signed base's original lookup")
			}
			copy(lookup, wrongDigest[:])
			return wrongRows, unavailable
		},
	}
	testConfigColdRowsRefused(t, "reused lookup", retained, source, bridge.ErrBaseRefused, "rows do not hash to rows_sha256")
	unavailable = ErrConfigRowsUnavailable
	testConfigColdRowsRefused(t, "rows unavailable", retained, source, ErrConfigRowsUnavailable, "base 2's rows")
	if calls != 4 || len(source.checks) != 0 {
		t.Fatalf("fallback reads %d, head checks %d", calls, len(source.checks))
	}
}

// A full cold restore retains the authenticated raw snapshot after the provider reuses its rows buffer.
func TestConfigColdBaseKeepsVerifiedProjectionSnapshot(t *testing.T) {
	vector := testLoadConfigLegacyAclWire(t)
	retained, networkId := vector.coldRetained(t, false)
	retained.Rows = nil
	borrowed := bytes.Clone(vector.Legacy.Rows)
	source := &testConfigColdRowsSource{
		testConfigRowsSource: newTestConfigRowsSource(),
		read: func(network Id, lookup []byte) ([]byte, error) {
			if network != networkId || !bytes.Equal(lookup, vector.Legacy.RowsSha256) {
				t.Fatal("the fallback did not receive the legacy base's lookup")
			}
			return borrowed, nil
		},
		beforeCheck: func() {
			borrowed[0] ^= 1
		},
	}
	log, err := RestoreConfigLog(testConfigLogSettings(), retained, source)
	if err != nil {
		t.Fatal(err)
	}
	if len(source.checks) != 1 || bytes.Equal(borrowed, vector.Legacy.Rows) ||
		!bytes.Equal(source.checks[0].Rows, vector.Legacy.Rows) {
		t.Fatal("the head checker did not keep the verified bytes when the source reused its buffer")
	}
	held := log.Retained()
	digest := [sha256.Size]byte(vector.Legacy.RowsSha256)
	if len(held.Entries) != 1 || !bytes.Equal(held.Entries[0], vector.Legacy.Entry) ||
		!bytes.Equal(held.Rows[digest], vector.Legacy.Rows) || !bytes.Equal(log.State().Pin().GetChain(), vector.Legacy.Chain) {
		t.Fatal("the restored log did not retain the signed entry, original rows and chain")
	}
}

// A signed ordinary tag admission still needs an authoritative owner row. Legacy field 12 bytes grant nothing while
// implicit_tag_owners is off.
func TestConfigOpaqueTagFieldDeniesOrdinaryAdmission(t *testing.T) {
	vector := testLoadConfigLegacyAclWire(t)
	tagId, err := IdFromBytes(vector.TagId)
	if err != nil {
		t.Fatal(err)
	}
	net := newTestConfigNet(t)
	rows := net.log.State().Rows()
	rows.Acl = vector.Legacy.Acl
	if verdict := net.pushBase(net.owner, rows, net.n, 2, 0); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state := net.log.State()
	listed, unknown := vector.namedField12(t)
	if state.aclRows.GetHasDocument() || len(state.aclRows.GetAtoms()) != 0 ||
		!bytes.Equal(state.aclRows.ProtoReflect().GetUnknown(), unknown) ||
		!slices.EqualFunc(state.aclRows.GetImplicitAdmissionTagIds(), listed, bytes.Equal) ||
		state.AuthFeatureOn(AuthFeatureImplicitTagOwners) {
		t.Fatal("the signed ACL did not have just the legacy tag bytes, with implicit_tag_owners off")
	}
	baseRowsSha256 := [sha256.Size]byte(state.Base().GetRowsSha256())
	legacyRows := net.log.Retained().Rows[baseRowsSha256]
	agent := net.device("ordinary agent", Id{})
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(agent, []Id{tagId}, true, net.timeMs+60*60*1000, 0), ErrConfigAuthority)
	if net.log.State().SidecarRow(agent.sidecarId) != nil {
		t.Fatal("opaque tag bytes authorized an ordinary admission")
	}
	if _, ok := net.log.State().Sponsor(agent.sidecarId); ok {
		t.Fatal("the denied admission established a sponsor")
	}
	if gate := net.apiAtTip(); gate.State().SidecarRow(agent.sidecarId) != nil {
		t.Fatal("the keyless log authorized the denied admission")
	}
	net.withTagOwner(tagId, net.ownerMemberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(agent, []Id{tagId}, true, net.timeMs+60*60*1000, 0))
	if sponsor, ok := net.log.State().Sponsor(agent.sidecarId); !ok || sponsor != net.ownerMemberId {
		t.Fatalf("the admitted agent's explicit tag owner: %s, %t", sponsor, ok)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: agent.sidecarId.Bytes(), SuspendId: aclTestSuspendId("ordinary agent"),
	})
	state = net.log.State()
	suspensions := state.aclRows.GetSuspensions()
	if !state.Suspended(agent.sidecarId) || len(suspensions) != 1 ||
		!bytes.Equal(suspensions[0].GetSigner(), net.owner.sidecarId.Bytes()) {
		t.Fatal("the signed Suspend did not keep the Owner's device as its signer")
	}
	if !bytes.Equal(state.aclRows.ProtoReflect().GetUnknown(), unknown) ||
		!slices.EqualFunc(state.aclRows.GetImplicitAdmissionTagIds(), listed, bytes.Equal) {
		t.Fatal("a folded Suspend lost the opaque fields or the list")
	}
	if got := net.log.Retained().Rows[baseRowsSha256]; len(legacyRows) == 0 || !bytes.Equal(got, legacyRows) {
		t.Fatal("an ACL change rewrote the previously signed rows")
	}
}

// A signed settings file from the same wire generation keeps its exact signed bytes. A reader that names field 12 takes
// its last length-delimited occurrence, a 16-byte id here, as the seal, which CheckServiceSettings refuses: no 32-byte
// commitment, and no implicit_tag_owners beside it, so a head holding it is refused rather than read two ways.
func TestConfigSignedLegacySettingsField12Preserved(t *testing.T) {
	vector := testLoadConfigLegacyAclWire(t)
	head, err := NewConfigHead(map[string][]byte{
		ConfigHeadGenesisPath:         vector.Genesis.Envelope,
		ConfigHeadServiceSettingsPath: vector.Settings.Envelope,
	})
	if err != nil {
		t.Fatal(err)
	}
	settings, signed, err := head.ServiceSettings()
	if err != nil {
		t.Fatal(err)
	}
	genesis, _ := head.Genesis()
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
		bridge.SignedKeyAlgDouble, genesis.GetOwnerIdentityPublicKey()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.GetSignerId(), genesis.GetOwnerSidecarId()) {
		t.Fatal("the signed settings do not name the verified genesis Owner device")
	}
	raw, err := head.ReadFile(ConfigHeadServiceSettingsPath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if !bytes.Equal(digest[:], vector.Settings.Sha256) || !bytes.Equal(raw, vector.Settings.Envelope) ||
		!bytes.Equal(signed.GetBody(), vector.Settings.Body) {
		t.Fatal("the signed settings bytes changed")
	}
	_, unknown := vector.namedField12(t)
	if !settings.GetMailStrict() || !bytes.Equal(settings.ProtoReflect().GetUnknown(), unknown) ||
		!bytes.Equal(settings.GetImplicitTagInventorySha256(), vector.TagId) {
		t.Fatalf("the reader lost the known setting or its opaque fields: unknown %x, seal %x",
			settings.ProtoReflect().GetUnknown(), settings.GetImplicitTagInventorySha256())
	}
	if got := testConfigMarshal(t, settings); bytes.Equal(got, vector.Settings.Encoded) {
		t.Fatal("the named field re-encodes as the old reader did")
	}
	if err := CheckServiceSettings(settings); !errors.Is(err, ErrConfigRule) {
		t.Fatalf("a 16-byte seal without the feature: %v", err)
	}
}

// A base's entry over rows, as makeBase makes it but carrying verdicts as given.
func (self *testConfigNet) makeBaseWithVerdicts(signer testConfigDevice, rows *bridge.ProjectionRows, foldedThrough uint64, configVersion uint64, threshold uint32, verdicts []byte) []byte {
	self.t.Helper()
	entryBytes := self.makeBase(signer, rows, foldedThrough, configVersion, threshold)
	entry := &bridge.AuthEntry{}
	signed := &bridge.Signed{}
	header := &bridge.ProjectionHeader{}
	if proto.Unmarshal(entryBytes, entry) != nil || proto.Unmarshal(entry.GetBody(), signed) != nil || proto.Unmarshal(signed.GetBody(), header) != nil {
		self.t.Fatal("a base that does not parse")
	}
	header.TailVerdicts = verdicts
	return self.makeEntry(bridge.AuthEntryKindBase, self.sign(signer, bridge.SignedType_SIGNED_PROJECTION_HEADER, header))
}

// A base entry's Signed header bytes, its rows and its time, as api's CheckBase takes them: api checks at the time it
// stamps.
func (self *testConfigNet) baseParts(entryBytes []byte) ([]byte, []byte, int64) {
	self.t.Helper()
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		self.t.Fatal(err)
	}
	_, header, err := configParseBase(entry)
	if err != nil {
		self.t.Fatal(err)
	}
	rows, err := self.source.Rows(self.networkId, header.GetRowsSha256())
	if err != nil {
		self.t.Fatal(err)
	}
	return entry.GetBody(), rows, entry.GetTimeMs()
}

// A rows-only gate at the tip, as api sequences by: every entry so far applied.
func (self *testConfigNet) apiAtTip() *ConfigLog {
	self.t.Helper()
	gate, err := NewConfigLogRowsOnly(testConfigLogSettings(), self.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := gate.ApplyRun(self.entries, self.rowsOnlySource()); err != nil {
		self.t.Fatal(err)
	}
	return gate
}

// The verdicts' codec: two bits an entry, little-endian within a byte, padding 0, exactly ceil(2n/8) bytes, no 3.
func TestConfigTailVerdictsCodec(t *testing.T) {
	verdicts := []uint8{1, 0, 2, 1, 1}
	data := configEncodeTailVerdicts(verdicts)
	if !bytes.Equal(data, []byte{0x61, 0x01}) {
		t.Fatalf("encoded %x", data)
	}
	decoded, err := configDecodeTailVerdicts(data, uint64(len(verdicts)))
	if err != nil || !bytes.Equal(decoded, verdicts) {
		t.Fatalf("decoded %v, %v", decoded, err)
	}
	if data := configEncodeTailVerdicts(nil); len(data) != 0 {
		t.Errorf("an empty tail: %x", data)
	}
	refusals := []struct {
		name  string
		data  []byte
		count uint64
	}{
		{name: "short", data: []byte{0x61}, count: 5},
		{name: "long", data: []byte{0x61, 0x01, 0x00}, count: 5},
		{name: "a 3", data: []byte{0x63, 0x01}, count: 5},
		{name: "a padding bit", data: []byte{0x61, 0x05}, count: 5},
		{name: "bytes for no entry", data: []byte{0x00}, count: 0},
	}
	for _, refusal := range refusals {
		if _, err := configDecodeTailVerdicts(refusal.data, refusal.count); err == nil {
			t.Errorf("%s decoded", refusal.name)
		}
	}
}

// DESIGN-DETAILS 5.6's TestANewDeviceTakesItsBasesTailVerdicts, 5.1's first run: the owner's device admits an agent
// under a tag its member owns, then a base keeping the fold moves the tag's ownership to another member in its head.
// A new device at that base would refuse the admission judged on its rows; it takes the base's verdict instead and
// holds the long-running reader's S(b), as does a rows-only gate.
func TestANewDeviceTakesItsBasesTailVerdictsUnderAMovedTagOwner(t *testing.T) {
	net := newTestConfigNet(t)
	tagId := testConfigId("tag t")
	net.withTagOwner(tagId, net.ownerMemberId)
	previousBase := net.log.State().Base()
	agent := net.device("agent d", Id{})
	admitted := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, true, net.timeMs+60*60*1000, 0))

	// the next head moves t to another member; the fold stays where the previous base left it
	other := testConfigId("member m3")
	rows := proto.Clone(net.log.baseRowsOf(t, previousBase)).(*bridge.ProjectionRows)
	aclRows := &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
		t.Fatal(err)
	}
	for _, atom := range aclRows.GetAtoms() {
		if bytes.Equal(atom.GetAtom(), tagId.Bytes()) {
			atom.TagOwnerMemberIds = [][]byte{other.Bytes()}
		}
	}
	rows.Acl = testConfigMarshal(t, aclRows)
	if verdict := net.pushBase(net.owner, rows, previousBase.GetFoldedThrough(), previousBase.GetConfigVersion()+1, 0); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if net.log.State().SidecarRow(agent.sidecarId) == nil {
		t.Fatal("the long-running reader lost the admission")
	}
	restored, err := RestoreConfigLog(testConfigLogSettings(), net.log.Retained(), net.source)
	if err != nil {
		t.Fatal(err)
	}
	if row := restored.State().SidecarRow(agent.sidecarId); row == nil || row.GetAdmittedAt() != admitted.Pin.GetVersion() {
		t.Fatalf("the new device's admission: %v", row)
	}
	if kept := restored.keptEntry(admitted.Pin.GetVersion()); kept == nil || !kept.verdictHeld || !kept.verdict.Accepted() {
		t.Error("the new device holds no verdict from the base's bits")
	}
	testConfigStatesEqual(t, restored.State(), net.log.State())
	net.everyReaderAgrees()
}

// 5.1's second run: a statement whose at lies before the first position a new device holds, accepted at its own
// position; a base folding below it, then a second keeping that fold. The new device at the second base holds entries
// from the statement's position on, and would refuse its at; it takes the verdict.
func TestANewDeviceTakesItsBasesTailVerdictsBelowItsFirstHeldPosition(t *testing.T) {
	net := newTestConfigNet(t)
	member := testConfigId("member early")
	early := net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{Header: net.header(), MemberId: member.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
	net.fold(net.owner, 1, 2)
	net.fold(net.owner, 1, 3)
	retained := net.log.Retained()
	first := &bridge.AuthEntry{}
	if err := proto.Unmarshal(retained.Entries[0], first); err != nil {
		t.Fatal(err)
	}
	if first.GetN() != early.Pin.GetVersion() {
		t.Fatalf("the new device holds from %d, the statement is at %d", first.GetN(), early.Pin.GetVersion())
	}
	restored, err := RestoreConfigLog(testConfigLogSettings(), retained, net.source)
	if err != nil {
		t.Fatal(err)
	}
	if restored.State().Member(member) == nil {
		t.Fatal("the new device refused a statement its base carried as taking effect")
	}
	testConfigStatesEqual(t, restored.State(), net.log.State())
	net.everyReaderAgrees()
}

// A base's bits that disagree with a present reader's verdicts fork it and are 403 at api: a flipped bit, a 2 on a
// SidecarAdmit, a 3, a short or a long bitmap, and a 1 at a BASE.
func TestABaseWhoseBitsDisagreeForks(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	second := net.device("m second", member)
	foldedThrough := net.n
	net.admitDevice(first, second, 0)                                                            // 1
	net.post(second, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("refused")) // 0
	net.fold(net.owner, foldedThrough, 2)                                                        // a BASE, 0
	_, proposalId := net.propose(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("by proposal"))
	if verdict := net.verdicts[net.n]; !verdict.Completed() || !bytes.Equal(verdict.CompletedProposalId, proposalId) {
		t.Fatalf("the proposal at k = 1: %v", verdict.Refusal)
	}
	rows := net.statesAt[foldedThrough].Rows()
	honest := net.tailVerdicts(foldedThrough)
	if !bytes.Equal(honest, []byte{0x81}) {
		t.Fatalf("honest verdicts %x", honest)
	}
	cases := []struct {
		name     string
		verdicts []byte
	}{
		{name: "a flipped bit", verdicts: []byte{0x85}},
		{name: "a 2 on a SidecarAdmit", verdicts: []byte{0x82}},
		{name: "a 3", verdicts: []byte{0x83}},
		{name: "short", verdicts: nil},
		{name: "long", verdicts: []byte{0x81, 0x00}},
		{name: "a 1 at a BASE", verdicts: []byte{0x91}},
		{name: "a completion carried as a 1", verdicts: []byte{0x41}},
	}
	api := net.apiAtTip()
	for _, c := range cases {
		entryBytes := net.makeBaseWithVerdicts(net.owner, rows, foldedThrough, 3, 0, c.verdicts)
		signedHeader, rowsBytes, timeMs := net.baseParts(entryBytes)
		if err := api.CheckBase(signedHeader, rowsBytes, timeMs); !errors.Is(err, ErrConfigRule) {
			t.Errorf("%s: api's check %v", c.name, err)
		}
		reader := net.newReader()
		if _, err := reader.Apply(entryBytes, net.source); !errors.Is(err, ErrConfigFork) {
			t.Errorf("%s: a present reader %v", c.name, err)
		}
	}
	entryBytes := net.makeBaseWithVerdicts(net.owner, rows, foldedThrough, 3, 0, honest)
	signedHeader, rowsBytes, timeMs := net.baseParts(entryBytes)
	if err := api.CheckBase(signedHeader, rowsBytes, timeMs); err != nil {
		t.Fatalf("the honest base at api: %v", err)
	}
	if verdict := net.push(entryBytes); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	net.everyReaderAgrees()
}

// DESIGN-DETAILS 5.6's TestATailOverTheCapIsRefusedAndForks: 4,097 entries unfolded are 403 at api and a fork at every
// reader; 4,096 land.
func TestATailOverTheCapIsRefusedAndForks(t *testing.T) {
	net := newTestConfigNet(t)
	for range configTailMax + 1 {
		if verdict := net.tick(&bridge.ApiTick{}); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	api := net.apiAtTip()
	rows := net.statesAt[1].Rows()
	over := net.makeBase(net.owner, rows, 1, 2, 0)
	signedHeader, rowsBytes, timeMs := net.baseParts(over)
	if err := api.CheckBase(signedHeader, rowsBytes, timeMs); !errors.Is(err, ErrConfigRule) {
		t.Errorf("api took a tail of %d: %v", configTailMax+1, err)
	}
	reader := net.newReader()
	if _, err := reader.Apply(over, net.source); !errors.Is(err, ErrConfigFork) {
		t.Errorf("a reader took a tail of %d: %v", configTailMax+1, err)
	}
	if verdict := net.fold(net.owner, 2, 2); !verdict.Accepted() {
		t.Fatalf("a tail of %d: %v", configTailMax, verdict.Refusal)
	}
	net.everyReaderAgrees()
}

// DESIGN-DETAILS 5.6's TestAFoldedThroughBelowThePreviousBaseForks: a folded_through between the previous base's and
// that base's own position is 403 at api and a fork if appended; the previous base's fold, or one at or past that base,
// lands.
func TestAFoldedThroughBelowThePreviousBaseForks(t *testing.T) {
	net := newTestConfigNet(t)
	net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(net.owner, testConfigId("b"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, 1, 2)
	previousBase := net.n
	net.admitMember(net.owner, testConfigId("c"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	between := net.makeBase(net.owner, net.statesAt[2].Rows(), 2, 3, 0)
	signedHeader, rowsBytes, timeMs := net.baseParts(between)
	if err := net.apiAtTip().CheckBase(signedHeader, rowsBytes, timeMs); !errors.Is(err, ErrConfigRule) {
		t.Errorf("api took a fold between: %v", err)
	}
	if _, err := net.newReader().Apply(between, net.source); !errors.Is(err, ErrConfigFork) {
		t.Errorf("a reader took a fold between: %v", err)
	}
	if verdict := net.fold(net.owner, previousBase, 3); !verdict.Accepted() {
		t.Fatalf("a fold at the previous base: %v", verdict.Refusal)
	}
	net.everyReaderAgrees()
}

// DESIGN-DETAILS 5.6's TestAVetoedProposalsReplayIsRefusedAfterAFold: a recovery proposal vetoed, a base folding both,
// then the proposal replayed verbatim: every reader refuses it, a new device from the ring its base's rows carry.
func TestAVetoedProposalsReplayIsRefusedAfterAFold(t *testing.T) {
	net := newTestConfigNet(t)
	key := testConfigRecovery(net.ownerMemberId, "owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	phone := net.device("owner phone", net.ownerMemberId)
	signedProposal := net.signByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(phone, nil, false, 0, 0)))
	proposed := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signedProposal))
	if !proposed.Accepted() {
		t.Fatal(proposed.Refusal)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: net.header(), ProposalId: proposed.StatementId[:]})
	net.fold(net.owner, net.n, 2)
	rows := net.log.State().Rows()
	if len(rows.GetRing()) == 0 || len(rows.GetProposals()) != 0 {
		t.Fatalf("the base's ring %d and proposals %d", len(rows.GetRing()), len(rows.GetProposals()))
	}

	replayed := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signedProposal))
	if replayed.Accepted() || !errors.Is(replayed.Refusal, ErrConfigReplay) {
		t.Fatalf("the replay: %v", replayed.Refusal)
	}
	net.everyReaderAgrees()
	for _, reader := range net.everyReader() {
		if len(reader.State().OpenProposalIds()) != 0 {
			t.Error("a reader holds the vetoed proposal open again")
		}
	}
}

// DESIGN-DETAILS 5.6's TestARefusedStatementResubmittedAfterItsReason: a self-admission refused with self_admit off,
// resubmitted verbatim once a head turns it on, takes effect at every reader alike, since the ring holds only what took
// effect.
func TestARefusedStatementResubmittedAfterItsReason(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(2))] = &protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF}
	net.fold(net.owner, net.n, 2)
	second := net.device("m second", member)
	signedAdmit := net.sign(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(second, nil, false, 0, 0))
	if refused := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signedAdmit)); refused.Accepted() || !errors.Is(refused.Refusal, ErrConfigAuthority) {
		t.Fatalf("with self_admit off: %v", refused.Refusal)
	}
	net.fold(net.owner, net.n, 3)
	if !net.log.State().SelfAdmit() {
		t.Fatal("self_admit is still off")
	}
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signedAdmit)); !verdict.Accepted() {
		t.Fatalf("resubmitted: %v", verdict.Refusal)
	}
	net.everyReaderAgrees()
}

// DESIGN-DETAILS 5.6's TestReapplyRecomputesRowSignersOnTheNewRows: a tail holding a tagged admission, its
// confirmation, a park's lift and a Suspend of a Delegation's agent, re-applied by a base, gives a long-running reader,
// a new device and a rows-only gate the same sponsor, confirm signer, live_since and key_dropped_at.
func TestReapplyRecomputesRowSignersOnTheNewRows(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	foldedThrough := net.n
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "ci delegation", []Id{ci}, 3, net.timeMs+30*day)
	agent := net.device("ci agent", Id{})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("ci tagged", Id{}), []Id{ci}, true, net.timeMs+day, 0))
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: agent.sidecarId.Bytes()})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: agent.sidecarId.Bytes(), SuspendId: aclTestSuspendId("agent")})
	before := net.log.State()
	if before.Delegation(delegation.id).GetKeyDroppedAt() == 0 {
		t.Fatal("the Suspend dropped no key")
	}
	net.fold(net.owner, foldedThrough, 3)
	after := net.log.State()
	if !proto.Equal(before.SidecarRow(agent.sidecarId), after.SidecarRow(agent.sidecarId)) ||
		!proto.Equal(before.Delegation(delegation.id), after.Delegation(delegation.id)) {
		t.Errorf("the re-applied rows differ from the reader's own:\n%v\n%v", before.SidecarRow(agent.sidecarId), after.SidecarRow(agent.sidecarId))
	}
	net.everyReaderAgrees()
}

// Whether readers of every kind hold the net's verdict at each position after the newest base, and its state, as
// everyReaderAgrees asks, each reader under the settings its kind takes here: another long-running reader, which judges
// every entry at its own position, under present, and a new device and a rows-only gate started at the newest base from
// what the net's reader retains, which judge nothing of its tail, under started.
func (self *testConfigNet) everyReaderAgreesUnder(present *ConfigLogSettings, started *ConfigLogSettings) {
	self.t.Helper()
	longRunning, err := NewConfigLog(present, self.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entryBytes := range self.entries {
		if _, err := longRunning.Apply(entryBytes, self.source); err != nil {
			self.t.Fatal(err)
		}
	}
	retained := self.log.Retained()
	restored, err := RestoreConfigLog(started, retained, self.source)
	if err != nil {
		self.t.Fatal(err)
	}
	gate, err := RestoreConfigLogRowsOnly(started, retained, self.rowsOnlySource(), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	from := self.log.State().Base().GetVersion() + 1
	for i, reader := range []*ConfigLog{longRunning, restored, gate} {
		for n := from; n <= self.n; n += 1 {
			want, got := self.log.keptEntry(n), reader.keptEntry(n)
			if want == nil || got == nil {
				self.t.Fatalf("reader %d: no verdict at %d", i, n)
			}
			if want.verdict.Accepted() != got.verdict.Accepted() ||
				testConfigRefusalClass(want.verdict.Refusal) != testConfigRefusalClass(got.verdict.Refusal) {
				self.t.Errorf("reader %d at %d: %v, the net's reader %v", i, n, got.verdict.Refusal, want.verdict.Refusal)
			}
		}
		testConfigStatesEqual(self.t, reader.State(), self.log.State())
	}
}

// The settings of a log that runs §16.6's spend check as the test's, as newAclTestGrantNet's does.
func testConfigSpendingLogSettings() *ConfigLogSettings {
	settings := testConfigLogSettings()
	settings.AclSpendCheck = &aclTestSpendCheck{}
	return settings
}

// QD-954's first case: a base's tail holds a tagged agent's admission and its sponsor's Suspend, class 1, and the base's
// head moves the tag to another member, so the admission's check refuses on the rebuilt rows. Neither is judged again:
// the agent stays admitted with its sponsor, and the Suspend folds from its body's verdict and the rebuilt rows to the
// row it had at its own position, its class, signer and position, at a long-running reader, a new device and a rows-only
// gate alike.
func TestReapplyFoldsASuspendAlikePastAMovedTagOwner(t *testing.T) {
	net := newTestConfigNet(t)
	tagId := testConfigId("tag t")
	tagOwner, ownerDevice := net.consentedMember("tag owner")
	net.withTagOwner(tagId, tagOwner)
	previousBase := net.log.State().Base()
	agent := net.device("agent", Id{})
	net.mustPost(ownerDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+60*60*1000, 0))
	net.mustPost(ownerDevice, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: agent.sidecarId.Bytes(), SuspendId: aclTestSuspendId("sponsor")})
	before := net.log.State().aclRows.GetSuspensions()
	if len(before) != 1 || before[0].GetSignerClass() != AclSuspendClassOwner || !bytes.Equal(before[0].GetSigner(), ownerDevice.sidecarId.Bytes()) {
		t.Fatalf("the sponsor's Suspend at its own position: %+v", before)
	}

	// the next head moves t to another member; the fold stays where the previous base left it
	rows := proto.Clone(net.log.baseRowsOf(t, previousBase)).(*bridge.ProjectionRows)
	aclRows := &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
		t.Fatal(err)
	}
	for _, atom := range aclRows.GetAtoms() {
		if bytes.Equal(atom.GetAtom(), tagId.Bytes()) {
			atom.TagOwnerMemberIds = [][]byte{testConfigId("member m3").Bytes()}
		}
	}
	rows.Acl = testConfigMarshal(t, aclRows)
	if verdict := net.pushBase(net.owner, rows, previousBase.GetFoldedThrough(), previousBase.GetConfigVersion()+1, 0); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state := net.log.State()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	if acl.CanApplyTag(ownerDevice.sidecarId, tagId) {
		t.Fatal("the head left the tag with its owner")
	}
	if sponsor, ok := state.Sponsor(agent.sidecarId); !ok || sponsor != tagOwner {
		t.Errorf("the re-applied admission's sponsor: %s, %v", sponsor, ok)
	}
	if after := state.aclRows.GetSuspensions(); len(after) != 1 || !proto.Equal(after[0], before[0]) {
		t.Errorf("the re-applied Suspend %+v, at its own position %+v", after, before)
	}
	if !state.Suspended(agent.sidecarId) {
		t.Error("the agent stands again past the base")
	}
	net.everyReaderAgrees()
}

// An Unsuspend with a stale id in a base's tail, a no-op at its own position, lifts nothing re-applied either: the
// Suspend of another id before it and the Suspend of its own id after it stay in force, at a long-running reader, a new
// device and a rows-only gate alike.
func TestReapplyOfAStaleUnsuspendLiftsNothingAlike(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	phone := net.device("m phone", member)
	net.admitDevice(laptop, phone, 0)
	foldedThrough := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: phone.sidecarId.Bytes(), SuspendId: aclTestSuspendId("other")})
	stale := net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: phone.sidecarId.Bytes(), SuspendId: aclTestSuspendId("stale")})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: phone.sidecarId.Bytes(), SuspendId: aclTestSuspendId("stale")})
	before := testConfigMarshal(t, &protocol.AclRows{Suspensions: net.log.State().aclRows.GetSuspensions()})
	if len(net.log.State().aclRows.GetSuspensions()) != 2 {
		t.Fatalf("the Suspends in force: %+v", net.log.State().aclRows.GetSuspensions())
	}

	net.fold(net.owner, foldedThrough, 2)
	state := net.log.State()
	if kept := net.log.keptEntry(stale.Pin.GetVersion()); kept == nil || !kept.verdict.Accepted() {
		t.Error("the stale Unsuspend's own verdict changed at the base")
	}
	if after := testConfigMarshal(t, &protocol.AclRows{Suspensions: state.aclRows.GetSuspensions()}); !bytes.Equal(after, before) {
		t.Errorf("the Suspends past the base: %+v", state.aclRows.GetSuspensions())
	}
	if !state.Suspended(phone.sidecarId) {
		t.Error("the stale Unsuspend lifted a Suspend")
	}
	net.everyReaderAgrees()
}

// A k-of-n Suspend whose cosign completes it in a base's tail reaches its fold through the cosign, which applies the
// proposed statement rather than re-applying it: its verdict is the body's still, so ReapplyStatement derives its
// class, k of n, on the rebuilt rows, and it folds to the row it had at its own position at a long-running reader, a
// new device and a rows-only gate alike.
func TestReapplyOfACompletedKOfNSuspendKeepsItsClass(t *testing.T) {
	team := newTestConfigTeam(t)
	foldedThrough := team.n
	subject := team.adminC.sidecarId
	_, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: team.header(), Subject: subject.Bytes(), SuspendId: aclTestSuspendId("k of n")})
	if verdict := team.cosign(team.adminB, proposalId); !verdict.Accepted() || !verdict.Completed() {
		t.Fatalf("the completing cosign: %v", verdict.Refusal)
	}
	before := team.log.State().aclRows.GetSuspensions()
	if len(before) != 1 || before[0].GetSignerClass() != AclSuspendClassAuthority {
		t.Fatalf("the k-of-n Suspend at its own position: %+v", before)
	}

	team.fold(team.owner, foldedThrough, 2)
	state := team.log.State()
	if after := state.aclRows.GetSuspensions(); len(after) != 1 || !proto.Equal(after[0], before[0]) {
		t.Errorf("the re-applied Suspend %+v, at its own position %+v", after, before)
	}
	if !state.Suspended(subject) {
		t.Error("the subject stands again past the base")
	}
	team.everyReaderAgrees()
}

// The same through a tick: a k-of-n Suspend that an AdminSet member's recovery key cosigns, so Recovery's window holds
// it, activated by a tick 72 h on, all in a base's tail. The tick applies the proposed statement rather than
// re-applying it, on the body's verdict, so ReapplyStatement derives its class there, and it folds to the row it had
// at the tick at a long-running reader, a new device and a rows-only gate alike.
func TestReapplyOfATickActivatedSuspendKeepsItsClass(t *testing.T) {
	team := newTestConfigTeam(t)
	key := testConfigRecovery(team.adminB.memberId, "admin b")
	// an AdminSet member's binding is itself k of n
	_, bindId := team.propose(team.adminB, bridge.SignedType_SIGNED_RECOVERY_BIND, team.recoveryBind(key))
	if bound := team.cosign(team.owner, bindId); !bound.Accepted() || !bound.Completed() {
		t.Fatalf("the binding: %v", bound.Refusal)
	}
	foldedThrough := team.n
	subject := team.adminC.sidecarId
	proposed := team.mustPost(team.owner, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, team.longProposal(bridge.SignedType_SIGNED_SUSPEND,
		&bridge.Suspend{Header: team.header(), Subject: subject.Bytes(), SuspendId: aclTestSuspendId("windowed")}))
	proposalId := proposed.StatementId[:]
	if cosigned := team.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{Header: team.header(), ProposalId: proposalId}); !cosigned.Accepted() || cosigned.Completed() {
		t.Fatalf("the recovery key's cosign: %v, completed %v", cosigned.Refusal, cosigned.Completed())
	}
	if team.log.State().Suspended(subject) {
		t.Fatal("a recovery key's cosign completed the Suspend")
	}
	team.wait(72 * testConfigHourMs)
	if activated := team.activate(proposalId); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	before := team.log.State().aclRows.GetSuspensions()
	if len(before) != 1 || before[0].GetSignerClass() != AclSuspendClassAuthority {
		t.Fatalf("the activated Suspend at the tick: %+v", before)
	}

	team.fold(team.owner, foldedThrough, 2)
	state := team.log.State()
	if after := state.aclRows.GetSuspensions(); len(after) != 1 || !proto.Equal(after[0], before[0]) {
		t.Errorf("the re-applied Suspend %+v, at the tick %+v", after, before)
	}
	if !state.Suspended(subject) {
		t.Error("the subject stands again past the base")
	}
	team.everyReaderAgrees()
}

// A grant activated under the requests rule a GrantActivate's action names, on a network whose log runs the test's
// spend check: the activation sequenced, and its position.
func testConfigGrantActivation(t *testing.T, requestId []byte) (*testConfigNet, *protocol.GrantActivate, testConfigDevice, uint64) {
	request := &protocol.AclRequestRule{
		RuleId:        requestId,
		SrcAtoms:      [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
		Targets:       []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)},
		Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()},
	}
	net := newAclTestGrantNet(t, request)
	phone := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	activate := newAclTestGrant(t, requestId, net.owner.sidecarId, []string{aclTestDst(phone.sidecarId)}, []string{"dial"}, 0).
		approve(t, net.ownerMemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.timeMs+60*60*1000).activate()
	activate.Header = net.header()
	activatedAt := net.mustPost(net.owner, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate).Pin.GetVersion()
	return net, activate, phone, activatedAt
}

// Whether the network's owner device reaches the phone at state.
func testConfigReaches(t *testing.T, net *testConfigNet, state *ConfigState, phone testConfigDevice) bool {
	t.Helper()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	return acl.Reach(AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(phone.sidecarId), time.UnixMilli(net.timeMs)).Allowed
}

// QD-954's GrantActivate whose source rule is gone: a base below the activation whose head deleted its requests rule
// ends the grant there, as the base's compile would (FS-14), and keeps its grant_id spent with its activation's
// retention, so a re-signed copy under a fresh header is refused as a replay; a long-running reader, a new device and
// a rows-only gate fold it alike.
func TestReapplyEndsAGrantWhoseRequestsRuleIsGoneAndKeepsItSpent(t *testing.T) {
	net, activate, phone, activatedAt := testConfigGrantActivation(t, testConfigId("gone requests rule").Bytes())
	spent := net.log.State().aclRows.GetSpentGrants()
	if !testConfigReaches(t, net, net.log.State(), phone) || len(spent) != 1 {
		t.Fatalf("the activated grant: %d spent rows", len(spent))
	}

	folded := net.statesAt[activatedAt-1]
	rows := folded.Rows()
	aclRows := proto.Clone(folded.aclRows).(*protocol.AclRows)
	aclRows.Requests = nil
	rows.Acl = testConfigMarshal(t, aclRows)
	if verdict := net.pushBase(net.owner, rows, activatedAt-1, folded.Base().GetConfigVersion()+1, folded.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state := net.log.State()
	if testConfigReaches(t, net, state, phone) || 0 < len(state.aclRows.GetRules()) {
		t.Errorf("the grant outlived its requests rule: %d rules", len(state.aclRows.GetRules()))
	}
	if after := state.aclRows.GetSpentGrants(); len(after) != 1 || !proto.Equal(after[0], spent[0]) {
		t.Errorf("the spent rows past the base %+v, at the activation %+v", after, spent)
	}
	if kept := net.log.keptEntry(activatedAt); kept == nil || !kept.verdict.Accepted() {
		t.Error("the activation's own verdict changed at the base")
	}

	resigned := proto.Clone(activate).(*protocol.GrantActivate)
	resigned.Header = net.header()
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_GRANT_ACTIVATE, resigned, ErrConfigReplay)
	net.everyReaderAgreesUnder(testConfigSpendingLogSettings(), testConfigSpendingLogSettings())
}

// A GrantActivate re-applied where its check would refuse folds as it took effect: a base below the activation whose
// head keeps its requests rule, re-applied by a new device and a rows-only gate that install no spend check, so §8.8's
// check would refuse every decision there (AclSpendCheckUnbuilt), folds the grant's rule, atom and spent row as the
// long-running reader that judged it does, and the grant reaches at all three alike (QD-954: the grant no longer ends
// at a base for that reason alone).
func TestReapplyFoldsAGrantWhereItsCheckWouldRefuse(t *testing.T) {
	net, activate, phone, activatedAt := testConfigGrantActivation(t, testConfigId("kept requests rule").Bytes())
	folded := net.statesAt[activatedAt-1]
	acl, err := folded.Acl()
	if err != nil {
		t.Fatal(err)
	}
	statement := &AclStatement{Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, Body: activate,
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId}}, N: activatedAt, TimeMs: net.timeMs}
	if _, err := acl.CheckStatement(statement, AclSpendCheckUnbuilt{}); !errors.Is(err, ErrConfigAuthority) {
		t.Fatalf("the activation judged with no spend check: %v", err)
	}
	activated := testConfigMarshal(t, net.log.State().aclRows)

	if verdict := net.pushBase(net.owner, folded.Rows(), activatedAt-1, folded.Base().GetConfigVersion()+1, folded.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state := net.log.State()
	if !testConfigReaches(t, net, state, phone) {
		t.Error("the re-applied grant does not reach")
	}
	if !bytes.Equal(testConfigMarshal(t, state.aclRows), activated) {
		t.Error("the re-applied grant folds other rows than its activation did")
	}
	unspending := testConfigLogSettings()
	unspending.AclSpendCheck = nil
	net.everyReaderAgreesUnder(testConfigSpendingLogSettings(), unspending)
}

// DESIGN-DETAILS 5.6's TestAFoldHoldsItsBaseRecords: a reader's head check needs the BASE entries among a fold's
// records, by the base's id with its position; a head missing one, or holding another, fails; and the chain recomputed
// from the genesis through a head's records reaches the log's A_ft.
func TestAFoldHoldsItsBaseRecords(t *testing.T) {
	net := newTestConfigNet(t)
	net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 2)
	net.admitMember(net.owner, testConfigId("b"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 3)
	check := net.source.checks[len(net.source.checks)-1]
	kinds := []uint32{}
	for _, record := range check.Folded {
		kinds = append(kinds, record.Kind)
	}
	if len(kinds) != 2 || kinds[0] != bridge.AuthEntryKindBase || kinds[1] != bridge.AuthEntryKindStatement {
		t.Fatalf("the records the third base folds: %v", kinds)
	}
	if !bytes.Equal(check.Folded[0].Id, net.log.keptEntry(3).verdict.StatementId[:]) {
		t.Error("a BASE record's id is not its header's")
	}

	// every record from 1 to the fold, bases included, as a head holds them
	records := []ConfigFoldRecord{}
	for n := uint64(1); n <= net.n-1; n += 1 {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(net.entries[n-1], entry); err != nil {
			t.Fatal(err)
		}
		_, id := configEntryStatementId(entry)
		record := ConfigFoldRecord{N: n, TimeMs: entry.GetTimeMs(), Kind: entry.GetKind(), Body: entry.GetBody()}
		if entry.GetKind() == bridge.AuthEntryKindBase {
			signed, _, err := configParseBase(entry)
			if err != nil {
				t.Fatal(err)
			}
			id = bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, signed.GetBody())
		}
		if entry.GetKind() != bridge.AuthEntryKindTick {
			record.Id = id[:]
		}
		records = append(records, record)
	}
	head := testConfigHead(t, net, records)
	foldedThrough := uint64(len(records))
	anchor := func(head *ConfigHead) error {
		_, err := CheckConfigBase(head, &ConfigHeadCheck{
			Header:         &bridge.ProjectionHeader{FoldedThrough: foldedThrough},
			GenesisChain:   bridge.GenesisChain(net.signedGenesis),
			FoldedFrom:     foldedThrough + 1,
			FirstPrevChain: net.statesAt[foldedThrough].chain,
		}, nil)
		return err
	}
	if err := anchor(head); err != nil {
		t.Fatalf("the chain through the head's records: %v", err)
	}
	withoutBase := append([]ConfigFoldRecord{}, records[:2]...)
	withoutBase = append(withoutBase, records[3:]...)
	if err := anchor(testConfigHead(t, net, withoutBase)); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Errorf("a head missing a BASE record: %v", err)
	}
	forged := append([]ConfigFoldRecord{}, records...)
	forged[2].Body = append(bytes.Clone(forged[2].Body), 0)
	if err := anchor(testConfigHead(t, net, forged)); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Errorf("a head holding another BASE body: %v", err)
	}
}

// DESIGN-DETAILS 5.6's TestAFarBehindReaderLinksThroughTheHead: a reader whose last pin lies below what api retains
// restarts at the newest base, its anchor recomputing the chain through the head's records past its pin; a pin off that
// chain, or a run whose first entry the head's chain does not reach, fails.
func TestAFarBehindReaderLinksThroughTheHead(t *testing.T) {
	net := newTestConfigNet(t)
	for _, label := range []string{"a", "b", "c"} {
		net.admitMember(net.owner, testConfigId(label), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	records := []ConfigFoldRecord{}
	for n := uint64(1); n <= net.n; n += 1 {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(net.entries[n-1], entry); err != nil {
			t.Fatal(err)
		}
		record := configFoldRecordOf(&configKeptEntry{n: n, entry: entry, verdict: net.log.keptEntryOrEmpty(n).verdict})
		records = append(records, record)
	}
	head := testConfigHead(t, net, records)
	foldedThrough := net.n
	held := net.statesAt[2].Pin()
	check := func(floor *bridge.AuthPin, firstPrevChain [sha256.Size]byte) error {
		_, err := CheckConfigBase(head, &ConfigHeadCheck{
			Header:         &bridge.ProjectionHeader{FoldedThrough: foldedThrough},
			GenesisChain:   bridge.GenesisChain(net.signedGenesis),
			FoldedFrom:     foldedThrough + 1,
			FirstPrevChain: firstPrevChain,
			Floor:          floor,
		}, nil)
		return err
	}
	if err := check(held, net.chain); err != nil {
		t.Fatalf("the reader's own pin on the head's chain: %v", err)
	}
	forgedPin := &bridge.AuthPin{Version: held.GetVersion(), Chain: make([]byte, sha256.Size)}
	if err := check(forgedPin, net.chain); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Errorf("a pin off the head's chain: %v", err)
	}
	if err := check(held, sha256.Sum256([]byte("another run"))); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Errorf("a run the head's chain does not reach: %v", err)
	}
}

// The rows of a base this log keeps, parsed.
func (self *ConfigLog) baseRowsOf(t testing.TB, header *bridge.ProjectionHeader) *bridge.ProjectionRows {
	t.Helper()
	rowsBytes, found := self.baseRows[[sha256.Size]byte(header.GetRowsSha256())]
	if !found {
		t.Fatal("no rows kept for the base")
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rowsBytes, rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// The kept entry at n, or an empty one with no verdict.
func (self *ConfigLog) keptEntryOrEmpty(n uint64) *configKeptEntry {
	if kept := self.keptEntry(n); kept != nil {
		return kept
	}
	return &configKeptEntry{}
}

// Public restore and live application still take their own copies. Neither
// the provider nor the caller can rewrite the log after the check returns.
func TestConfigReplayRetainedBytesStayPrivate(t *testing.T) {
	net, _, _ := newTestConfigSecondOwnerDeviceBase(t)
	net.tick(&bridge.ApiTick{})
	for _, rowsOnly := range []bool{false, true} {
		retained := net.log.Retained()
		net.source.checks = nil
		var reader *ConfigLog
		var err error
		if rowsOnly {
			reader, err = RestoreConfigLogRowsOnly(testConfigLogSettings(), retained, net.rowsOnlySource(), net.log.Pin())
		} else {
			reader, err = RestoreConfigLog(testConfigLogSettings(), retained, net.source)
		}
		if err != nil {
			t.Fatal(err)
		}
		next := net.makeEntry(bridge.AuthEntryKindTick, nil)
		if _, err := reader.Apply(next, net.source); err != nil {
			t.Fatal(err)
		}
		before := reader.Retained()
		clear(next)
		for _, entry := range retained.Entries {
			clear(entry)
		}
		for _, rows := range retained.Rows {
			clear(rows)
		}
		for _, check := range net.source.checks {
			clear(check.Rows)
		}
		after := reader.Retained()
		if len(after.Entries) != len(before.Entries) || len(after.Rows) != len(before.Rows) {
			t.Fatal("the retained range changed after its inputs were released")
		}
		for i, raw := range before.Entries {
			if !bytes.Equal(raw, after.Entries[i]) {
				t.Fatalf("caller rewrote retained entry %d, rows-only %t", i, rowsOnly)
			}
		}
		for digest, rows := range before.Rows {
			if !bytes.Equal(rows, after.Rows[digest]) || sha256.Sum256(after.Rows[digest]) != digest {
				t.Fatalf("caller rewrote retained rows, rows-only %t", rowsOnly)
			}
		}
	}
}

// Whoever keeps the log takes no base from an admin's device while it or its person is suspended, and takes one again
// once that is lifted. The device signs none meanwhile either, and what readers ask of a base's signer stays the same.
func TestASuspendedAdminsDeviceSignsNoBase(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("suspended")
	// an Owner alone suspends no Admin's device, but its own person's other device does (§8.8)
	phone := net.device("suspended phone", admin.memberId)
	net.admitDevice(net.owner, phone, 0)
	check := func() error {
		t.Helper()
		state := net.log.State()
		return net.apiAtTip().CheckBase(net.baseParts(net.makeBase(admin, state.Rows(), net.n, state.Base().GetConfigVersion(), state.threshold)))
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	for _, suspension := range []struct {
		subjectId Id
		signer    testConfigDevice
	}{{admin.sidecarId, phone}, {admin.memberId, net.owner}} {
		subjectId := suspension.subjectId
		suspendId := aclTestSuspendId(subjectId.String())
		net.mustPost(suspension.signer, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: subjectId.Bytes(), SuspendId: suspendId})
		if err := check(); !errors.Is(err, ErrConfigAuthority) {
			t.Errorf("a base while %s is suspended: %v", subjectId, err)
		}
		state := net.log.State()
		if err := configCheckBaseWriter(state, admin.sidecarId); !errors.Is(err, ErrConfigHeadMismatch) || !state.IsConfigWriter(admin.sidecarId) {
			t.Errorf("the device while %s is suspended: %v, a writer to readers %t", subjectId, err, state.IsConfigWriter(admin.sidecarId))
		}
		net.mustPost(suspension.signer, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: subjectId.Bytes(), SuspendId: suspendId})
		if err := check(); err != nil || configCheckBaseWriter(net.log.State(), admin.sidecarId) != nil {
			t.Errorf("a base once %s is no longer suspended: %v", subjectId, err)
		}
	}
}

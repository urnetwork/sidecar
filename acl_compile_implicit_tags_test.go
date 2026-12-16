// The implicit tag owners' compile (QD-1587, QD-1754, QD-1801; acl_compile_implicit_tags.go): a head flagged
// implicit_tag_owners with no document reads its tags file strictly and checks it against every other selector class,
// then projects the eligible ids into AclRows.implicit_admission_tag_ids only where its ServiceSettings seal that very
// inventory, refusing an unsealed or wrongly sealed one; a document suppresses it; a head without the flag compiles as
// it did. Pure, on every leg: the worlds are aclCompileWorld's hand-built inputs, given the tags file a
// head would hold, and config_state_test.go's signed Genesis for the head-built ones.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's input as a head would give it under features: the tags table in name order and its exact bytes.
func (self *aclCompileWorld) implicitTagsInput(t testing.TB, features AuthFeature) *AclCompileInput {
	t.Helper()
	slices.SortFunc(self.tags.Atoms, func(a *protocol.ConfigAtomName, b *protocol.ConfigAtomName) int {
		return strings.Compare(a.GetName(), b.GetName())
	})
	input := self.input()
	input.AuthFeatures = features
	input.tagsFile = aclCompileTagsFile{read: true, present: true, raw: testConfigMarshal(t, self.tags)}
	return input
}

// A tags row of name at atomId, its id chosen by the test rather than the world's label.
func (self *aclCompileWorld) tagAt(name string, atomId Id) {
	self.tags.Atoms = append(self.tags.Atoms, &protocol.ConfigAtomName{Name: name, AtomId: atomId.Bytes()})
}

// The input sealed as an activation seals it: its tags file's commitment in the settings' field, derived here from
// the file's bytes alone, independently of the strict read, so a file the read refuses is sealed too: SHA-256 over
// the inventory's domain, the network id, whether the file is present, and its exact bytes, length-prefixed.
func testAclImplicitTagsSeal(t testing.TB, input *AclCompileInput) *AclCompileInput {
	t.Helper()
	data := append([]byte("urnetwork-sidecar-v1/implicit-tag-inventory\x00"), input.NetworkId.Bytes()...)
	presence := byte(0)
	if input.tagsFile.present {
		presence = 1
	}
	data = append(data, presence)
	data = binary.BigEndian.AppendUint64(data, uint64(len(input.tagsFile.raw)))
	commitment := sha256.Sum256(append(data, input.tagsFile.raw...))
	input.implicitTagInventorySha256 = commitment[:]
	return input
}

// The ids of a compile's direct-admission list.
func testAclImplicitTagsListed(rows *protocol.AclRows) []Id {
	listed := []Id{}
	for _, raw := range rows.GetImplicitAdmissionTagIds() {
		listed = append(listed, Id(raw))
	}
	return listed
}

// raw with an unknown field 15 after its rows, which a lenient decode keeps and a strict read refuses.
func testAclImplicitTagsPadded(raw []byte) []byte {
	return protowire.AppendVarint(protowire.AppendTag(slices.Clone(raw), 15, protowire.VarintType), 1)
}

// Fails unless err is a compile refusal whose text holds want.
func testAclImplicitTagsRefused(t *testing.T, label string, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrAclCompile) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want a compile refusal naming %q", label, err, want)
	}
}

// The bit is 16, named implicit_tag_owners and registered: every reader of this build implements it (QD-1801).
func TestCompileAclImplicitTagOwnersBitIsRegistered(t *testing.T) {
	if AuthFeatureImplicitTagOwners != AuthFeature(16) || AuthFeaturesImplemented()&AuthFeatureImplicitTagOwners == 0 {
		t.Fatalf("the implicit tag owners bit is %s, implemented %t", AuthFeatureImplicitTagOwners,
			AuthFeaturesImplemented()&AuthFeatureImplicitTagOwners != 0)
	}
	if feature, err := ParseAuthFeature("implicit_tag_owners"); err != nil || feature != AuthFeatureImplicitTagOwners ||
		AuthFeatureImplicitTagOwners.String() != "implicit_tag_owners" || ParseAuthFeatureNames("listeners,implicit_tag_owners") != AuthFeatureListeners|AuthFeatureImplicitTagOwners {
		t.Fatalf("the feature's name: %s, %v", feature, err)
	}
	settings := DefaultAclImplicitTagSettings()
	if settings.AdmissionTagMaxCount != 4096 || settings.PreviewRowMaxCount != 8192 ||
		settings.PreviewMaxByteCount != (aclTagMaxByteCount+22)*8192 {
		t.Fatalf("the format's bounds: %+v", settings)
	}

	// the seal: none, or a 32-byte commitment beside the feature
	sealed := bytes.Repeat([]byte{0x5e}, sha256.Size)
	for _, test := range []struct {
		settings *protocol.ServiceSettings
		want     string
	}{
		{settings: &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureImplicitTagOwners)}},
		{settings: &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureImplicitTagOwners), ImplicitTagInventorySha256: sealed}},
		{settings: &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureImplicitTagOwners), ImplicitTagInventorySha256: sealed[1:]},
			want: "of 31 bytes"},
		{settings: &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureListeners), ImplicitTagInventorySha256: sealed},
			want: "without implicit_tag_owners"},
	} {
		err := CheckServiceSettings(test.settings)
		if test.want == "" && err != nil || test.want != "" && (!errors.Is(err, ErrConfigRule) || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%v: %v, want %q", test.settings, err, test.want)
		}
	}
}

// A flagged head with no document projects the list only where its settings seal the inventory: unsealed, or sealed
// over other bytes, its rows and local policy are refused alike; sealed, the eligible ordinary ids are listed in byte
// order, the mail indexer's tag left out, and every other row is the unflagged compile's. The same head without the
// flag compiles the rows a hand-built input does, so reading the tags file changes nothing unflagged.
func TestCompileAclImplicitTagOwnersProjectsOnlyASealedInventory(t *testing.T) {
	world := newAclCompileWorld("implicit tag owners")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("laptop", owner)
	world.agent("server", owner, "server")
	world.tag(aclMailIndexerTag)
	world.tag("ci")

	flagged := world.implicitTagsInput(t, AuthFeatureImplicitTagOwners|AuthFeatureListeners)
	_, err := CompileAcl(flagged)
	testAclImplicitTagsRefused(t, "the unsealed rows", err, "not the implicit tag inventory")
	if !errors.Is(err, ErrImplicitTagInventoryUnsealed) {
		t.Errorf("the unsealed refusal: %v", err)
	}
	_, err = CompileAclLocal(flagged)
	testAclImplicitTagsRefused(t, "the unsealed local policy", err, "not the implicit tag inventory")
	otherSeal := world.implicitTagsInput(t, AuthFeatureImplicitTagOwners|AuthFeatureListeners)
	otherSeal.tagsFile.raw = testConfigMarshal(t, &protocol.ConfigAtomTable{})
	testAclImplicitTagsSeal(t, otherSeal)
	otherSeal.tagsFile.raw = flagged.tagsFile.raw
	_, err = CompileAcl(otherSeal)
	testAclImplicitTagsRefused(t, "another inventory's seal", err, "not the implicit tag inventory")
	shortSeal := world.implicitTagsInput(t, AuthFeatureImplicitTagOwners|AuthFeatureListeners)
	shortSeal.implicitTagInventorySha256 = testAclImplicitTagsSeal(t, world.implicitTagsInput(t, 0)).implicitTagInventorySha256[:16]
	_, err = CompileAcl(shortSeal)
	testAclImplicitTagsRefused(t, "a short seal", err, "not the implicit tag inventory")

	sealed := testAclImplicitTagsSeal(t, world.implicitTagsInput(t, AuthFeatureImplicitTagOwners|AuthFeatureListeners))
	sealedRows, err := CompileAcl(sealed)
	if err != nil {
		t.Fatalf("the sealed rows: %v", err)
	}
	if _, err := CompileAclLocal(sealed); err != nil {
		t.Fatalf("the sealed local policy: %v", err)
	}
	want := []Id{world.tag("ci"), world.tag("server")}
	slices.SortFunc(want, Id.Cmp)
	if listed := testAclImplicitTagsListed(sealedRows); !slices.Equal(listed, want) {
		t.Errorf("the listed ids %v, want %v", listed, want)
	}
	for _, atom := range sealedRows.GetAtoms() {
		if 0 < len(atom.GetTagOwnerMemberIds()) {
			t.Errorf("a listed tag's atom gained an owner: %v", atom)
		}
	}
	unflaggedListeners, err := CompileAcl(world.implicitTagsInput(t, AuthFeatureListeners))
	if err != nil {
		t.Fatal(err)
	}
	stripped := proto.Clone(sealedRows).(*protocol.AclRows)
	stripped.ImplicitAdmissionTagIds = nil
	if !proto.Equal(stripped, unflaggedListeners) {
		t.Error("the list changed another row")
	}

	unflagged := world.implicitTagsInput(t, AuthFeatureListeners)
	rows, err := CompileAcl(unflagged)
	if err != nil {
		t.Fatal(err)
	}
	byHand := world.input()
	byHand.AuthFeatures = AuthFeatureListeners
	wantRows, err := CompileAcl(byHand)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(rows, wantRows) {
		t.Error("the tags file's bytes changed an unflagged compile")
	}
	// the implicit document gives the server's tag no owner and no row: nothing applies it
	for _, atom := range rows.GetAtoms() {
		if Id(atom.GetAtom()) == world.tag("server") || 0 < len(atom.GetTagOwnerMemberIds()) {
			t.Errorf("an unflagged head with no document gave a tag a row: %v", atom)
		}
	}
	if 0 < len(rows.GetImplicitAdmissionTagIds()) {
		t.Error("an unflagged head listed ids")
	}
}

// Under a document the list is suppressed: the flag changes no row, and the tags file is not read strictly.
func TestCompileAclImplicitTagOwnersDocumentSuppresses(t *testing.T) {
	world := newAclCompileWorld("implicit tag owners document")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("laptop", owner)
	world.tag("server")
	world.setPolicy(t, `{"tagOwners": {"tag:server": ["autogroup:admin"]},
		"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`)
	want, err := CompileAcl(world.implicitTagsInput(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	flagged := world.implicitTagsInput(t, AuthFeatureImplicitTagOwners)
	flagged.tagsFile.raw = testAclImplicitTagsPadded(flagged.tagsFile.raw)
	rows, err := CompileAcl(flagged)
	if err != nil {
		t.Fatalf("a flagged head with a document: %v", err)
	}
	if !proto.Equal(rows, want) {
		t.Error("the flag changed a document's rows")
	}
	sealed := testAclImplicitTagsSeal(t, world.implicitTagsInput(t, AuthFeatureImplicitTagOwners))
	if rows, err := CompileAcl(sealed); err != nil || !proto.Equal(rows, want) || 0 < len(rows.GetImplicitAdmissionTagIds()) {
		t.Errorf("a sealed head with a document listed ids or changed its rows: %v", err)
	}
}

// The list is the head's exact bytes: noncanonical bytes, an input with no head's tags file, and an input whose tags
// are not the file's are each refused before any list exists.
func TestCompileAclImplicitTagOwnersReadsTheHeadsExactBytes(t *testing.T) {
	world := newAclCompileWorld("implicit tag owners bytes")
	world.tag("server")

	padded := world.implicitTagsInput(t, AuthFeatureImplicitTagOwners)
	padded.tagsFile.raw = testAclImplicitTagsPadded(padded.tagsFile.raw)
	_, err := CompileAcl(padded)
	testAclImplicitTagsRefused(t, "an unknown field", err, "unknown field")

	byHand := world.input()
	byHand.AuthFeatures = AuthFeatureImplicitTagOwners
	_, err = CompileAcl(byHand)
	testAclImplicitTagsRefused(t, "an input built by hand", err, "the head's own tags file")

	swapped := world.implicitTagsInput(t, AuthFeatureImplicitTagOwners)
	swapped.Tags = &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{{Name: "server", AtomId: world.id("another").Bytes()}}}
	_, err = CompileAcl(swapped)
	testAclImplicitTagsRefused(t, "swapped tags", err, "not the head's tags file")

	outOfOrder := newAclCompileWorld("implicit tag owners order")
	outOfOrder.tag("zeta")
	outOfOrder.tag("alpha")
	input := outOfOrder.input()
	input.AuthFeatures = AuthFeatureImplicitTagOwners
	input.tagsFile = aclCompileTagsFile{read: true, present: true, raw: testConfigMarshal(t, outOfOrder.tags)}
	_, err = CompileAcl(input)
	testAclImplicitTagsRefused(t, "names out of order", err, "out of name order")
}

// A listed id another selector class holds refuses the head: a group, a derived atom the compile materializes, an
// activated grant's source, a statement's atom row, network:*, tag:enclave's atom under another name, and an enclave
// claim under any name but the one deriving its id. A claim under that name is the enclave's, never listed.
func TestCompileAclImplicitTagOwnersRefusesAnotherSelectorsId(t *testing.T) {
	enclaveId := Id{0x7e, 0x11}
	enclaveName := "enclave-" + hex.EncodeToString(enclaveId.Bytes())
	for _, test := range []struct {
		name  string
		build func(world *aclCompileWorld, input func(features AuthFeature) *AclCompileInput) *AclCompileInput
		want  string
	}{
		{
			name: "a group's id",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", world.group("ops"))
				return input(AuthFeatureImplicitTagOwners)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "a derived atom the compile materializes",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", AclDerivedAtom(AclDerivedAtomMember, world.id("member owner@acme.example").Bytes()))
				compiled := input(AuthFeatureImplicitTagOwners | AuthFeatureComputePolicy)
				compiled.ComputeRecord = []byte(`{"compute": {"providers": ["chutes"],
					"budgets": [{"subjects": ["user:owner@acme.example"], "per": "member", "day_usd": 3}]}}`)
				return compiled
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "an activated grant's source",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				source := AclDerivedAtom(AclDerivedAtomSidecar, world.id("sidecar laptop").Bytes())
				world.tagAt("server", source)
				world.statements.Rules = append(world.statements.Rules, &protocol.AclRule{
					RuleId: world.id("activated grant").Bytes(), SourceRuleId: world.id("a request no head holds").Bytes(),
					SrcAtoms: [][]byte{source.Bytes()},
				})
				return input(AuthFeatureImplicitTagOwners)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "a statement's atom row",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				atomId := AclDerivedAtom(AclDerivedAtomSidecar, world.id("sidecar phone").Bytes())
				world.tagAt("server", atomId)
				world.statements.Atoms = append(world.statements.Atoms, &protocol.AclAtom{Atom: atomId.Bytes()})
				return input(AuthFeatureImplicitTagOwners)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "network:*",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", aclNetworkWildcardAtom())
				return input(AuthFeatureImplicitTagOwners)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "tag:enclave's atom under another name",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", EnclaveTagAtom())
				return input(AuthFeatureImplicitTagOwners)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "an enclave's claim under an ordinary name",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", EnclaveIdTagAtom(enclaveId))
				compiled := input(AuthFeatureImplicitTagOwners)
				compiled.tagClaims = []*bridge.TagClaimRow{{TagId: EnclaveIdTagAtom(enclaveId).Bytes()}}
				return compiled
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "an enclave's claim under another enclave's name",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				claimed := world.id("an id no enclave name derives")
				world.tagAt(enclaveName, claimed)
				compiled := input(AuthFeatureImplicitTagOwners)
				compiled.tagClaims = []*bridge.TagClaimRow{{TagId: claimed.Bytes()}}
				return compiled
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "an enclave's claim under its own name",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt(enclaveName, EnclaveIdTagAtom(enclaveId))
				world.tag("server")
				compiled := input(AuthFeatureImplicitTagOwners)
				compiled.tagClaims = []*bridge.TagClaimRow{{TagId: EnclaveIdTagAtom(enclaveId).Bytes()}}
				return compiled
			},
		},
		{
			name: "an unrelated id",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tag("server")
				world.group("ops")
				return input(AuthFeatureImplicitTagOwners)
			},
		},
	} {
		world := newAclCompileWorld("implicit tag owners " + test.name)
		owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
		world.device("laptop", owner)
		input := test.build(world, func(features AuthFeature) *AclCompileInput {
			return testAclImplicitTagsSeal(t, world.implicitTagsInput(t, features))
		})
		rows, err := CompileAcl(input)
		if test.want == "" {
			// the enclave's own name and the group stay off the list: only the ordinary server tag is listed
			if listed := testAclImplicitTagsListed(rows); err != nil || !slices.Equal(listed, []Id{world.tag("server")}) {
				t.Errorf("%s: %v, listed %v", test.name, err, listed)
			}
		} else {
			testAclImplicitTagsRefused(t, test.name, err, test.want)
		}
		// the same world without the flag compiles: the classes are checked only for a list
		input.AuthFeatures &^= AuthFeatureImplicitTagOwners
		if _, err := CompileAcl(input); err != nil {
			t.Errorf("%s, unflagged: %v", test.name, err)
		}
	}
}

// NewAclCompileInput keeps the tags file as the head holds it, present or absent, the log's claims and the settings'
// seal, so a flagged head built from signed files lists its ordinary ids where its settings seal its own tags file
// (an absent one included) and is refused where they seal none, and the same files unflagged compile.
func TestCompileAclImplicitTagOwnersFromAHead(t *testing.T) {
	net := newTestConfigNet(t)
	tags := testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "mail", AtomId: testConfigId("implicit tag owners mail").Bytes()},
		{Name: "server", AtomId: testConfigId("implicit tag owners server").Bytes()},
	}})
	settings := func(features AuthFeature) []byte {
		return net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{AuthFeatures: uint32(features)})
	}
	sealedOver := func(present bool, raw []byte) []byte {
		inventory, err := aclReadImplicitTagInventory(net.networkId, present, raw, aclImplicitTagNamespaces{})
		if err != nil {
			t.Fatal(err)
		}
		return net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{
			AuthFeatures: uint32(AuthFeatureImplicitTagOwners), ImplicitTagInventorySha256: inventory.commitment[:],
		})
	}
	claims := []*bridge.TagClaimRow{{TagId: EnclaveTagAtom().Bytes(), Admins: true}}
	for _, test := range []struct {
		name     string
		files    map[string][]byte
		present  bool
		features AuthFeature
		want     string
		listed   []Id
	}{
		{name: "flagged, unsealed", files: map[string][]byte{ConfigHeadTagsPath: tags, ConfigHeadServiceSettingsPath: settings(AuthFeatureImplicitTagOwners)},
			present: true, features: AuthFeatureImplicitTagOwners, want: "not the implicit tag inventory"},
		{name: "flagged, no tags file, unsealed", files: map[string][]byte{ConfigHeadServiceSettingsPath: settings(AuthFeatureImplicitTagOwners)},
			features: AuthFeatureImplicitTagOwners, want: "not the implicit tag inventory"},
		{name: "flagged, sealed over the absent file", files: map[string][]byte{ConfigHeadTagsPath: tags, ConfigHeadServiceSettingsPath: sealedOver(false, nil)},
			present: true, features: AuthFeatureImplicitTagOwners, want: "not the implicit tag inventory"},
		{name: "flagged, sealed", files: map[string][]byte{ConfigHeadTagsPath: tags, ConfigHeadServiceSettingsPath: sealedOver(true, tags)},
			present: true, features: AuthFeatureImplicitTagOwners, listed: []Id{testConfigId("implicit tag owners server")}},
		{name: "flagged, no tags file, sealed", files: map[string][]byte{ConfigHeadServiceSettingsPath: sealedOver(false, nil)},
			features: AuthFeatureImplicitTagOwners, listed: []Id{}},
		{name: "unflagged", files: map[string][]byte{ConfigHeadTagsPath: tags, ConfigHeadServiceSettingsPath: settings(AuthFeatureListeners)},
			present: true, features: AuthFeatureListeners},
		{name: "no settings", files: map[string][]byte{ConfigHeadTagsPath: tags}, present: true},
	} {
		files := map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis}
		for path, data := range test.files {
			files[path] = data
		}
		head, err := NewConfigHead(files)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		input, err := NewAclCompileInput(head, &ConfigCompileRows{TagClaims: claims})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if !input.tagsFile.read || input.tagsFile.present != test.present || len(input.tagClaims) != 1 ||
			(test.present && string(input.tagsFile.raw) != string(tags)) || (!test.present && input.tagsFile.raw != nil) ||
			input.AuthFeatures != test.features {
			t.Errorf("%s: the input kept %+v, %d claims, features %s", test.name, input.tagsFile, len(input.tagClaims), input.AuthFeatures)
		}
		rows, err := CompileAcl(input)
		if test.want == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			if listed := testAclImplicitTagsListed(rows); (test.listed != nil || len(listed) != 0) && !slices.Equal(listed, test.listed) {
				t.Errorf("%s: listed %v, want %v", test.name, listed, test.listed)
			}
			continue
		}
		testAclImplicitTagsRefused(t, test.name, err, test.want)
	}
}

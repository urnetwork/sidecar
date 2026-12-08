// The implicit tag owners' compile half (QD-1587, QD-1754; acl_compile_implicit_tags.go): a head flagged
// implicit_tag_owners with no document reads its tags file strictly and checks it against every other selector class,
// then refuses, since this release has no field to project the list into; a document suppresses it; a head without the
// flag compiles as it did. Pure, on every leg: the worlds are aclCompileWorld's hand-built inputs, given the tags file a
// head would hold, and config_state_test.go's signed Genesis for the head-built ones.

package sidecar

import (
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

// The prospective bit is the writer's vetoed one, which the format does not name yet.
func TestCompileAclImplicitTagOwnersBitIsTheVetoedOne(t *testing.T) {
	if aclImplicitTagOwnersFeature != AuthFeature(16) || AuthFeaturesImplemented()&aclImplicitTagOwnersFeature != 0 {
		t.Fatalf("the implicit tag owners bit is %s, implemented %t", aclImplicitTagOwnersFeature,
			AuthFeaturesImplemented()&aclImplicitTagOwnersFeature != 0)
	}
	settings := DefaultAclImplicitTagSettings()
	if settings.AdmissionTagMaxCount != 4096 || settings.PreviewRowMaxCount != 8192 ||
		settings.PreviewMaxByteCount != (aclTagMaxByteCount+22)*8192 {
		t.Fatalf("the format's bounds: %+v", settings)
	}
}

// A flagged head with no document reaches the list and refuses there, its rows and local policy alike; the same head
// without the flag compiles the rows a hand-built input does, so reading the tags file changes nothing unflagged.
func TestCompileAclImplicitTagOwnersRefusedUntilProjected(t *testing.T) {
	world := newAclCompileWorld("implicit tag owners")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.device("laptop", owner)
	world.agent("server", owner, "server")
	world.tag(aclMailIndexerTag)

	flagged := world.implicitTagsInput(t, aclImplicitTagOwnersFeature|AuthFeatureListeners)
	_, err := CompileAcl(flagged)
	testAclImplicitTagsRefused(t, "the flagged rows", err, "no projection in this release")
	_, err = CompileAclLocal(flagged)
	testAclImplicitTagsRefused(t, "the flagged local policy", err, "no projection in this release")

	unflagged := world.implicitTagsInput(t, AuthFeatureListeners)
	rows, err := CompileAcl(unflagged)
	if err != nil {
		t.Fatal(err)
	}
	byHand := world.input()
	byHand.AuthFeatures = AuthFeatureListeners
	want, err := CompileAcl(byHand)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(rows, want) {
		t.Error("the tags file's bytes changed an unflagged compile")
	}
	// the implicit document gives the server's tag no owner and no row: nothing applies it
	for _, atom := range rows.GetAtoms() {
		if Id(atom.GetAtom()) == world.tag("server") || 0 < len(atom.GetTagOwnerMemberIds()) {
			t.Errorf("an unflagged head with no document gave a tag a row: %v", atom)
		}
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
	flagged := world.implicitTagsInput(t, aclImplicitTagOwnersFeature)
	flagged.tagsFile.raw = testAclImplicitTagsPadded(flagged.tagsFile.raw)
	rows, err := CompileAcl(flagged)
	if err != nil {
		t.Fatalf("a flagged head with a document: %v", err)
	}
	if !proto.Equal(rows, want) {
		t.Error("the flag changed a document's rows")
	}
}

// The list is the head's exact bytes: noncanonical bytes, an input with no head's tags file, and an input whose tags
// are not the file's are each refused before any list exists.
func TestCompileAclImplicitTagOwnersReadsTheHeadsExactBytes(t *testing.T) {
	world := newAclCompileWorld("implicit tag owners bytes")
	world.tag("server")

	padded := world.implicitTagsInput(t, aclImplicitTagOwnersFeature)
	padded.tagsFile.raw = testAclImplicitTagsPadded(padded.tagsFile.raw)
	_, err := CompileAcl(padded)
	testAclImplicitTagsRefused(t, "an unknown field", err, "unknown field")

	byHand := world.input()
	byHand.AuthFeatures = aclImplicitTagOwnersFeature
	_, err = CompileAcl(byHand)
	testAclImplicitTagsRefused(t, "an input built by hand", err, "the head's own tags file")

	swapped := world.implicitTagsInput(t, aclImplicitTagOwnersFeature)
	swapped.Tags = &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{{Name: "server", AtomId: world.id("another").Bytes()}}}
	_, err = CompileAcl(swapped)
	testAclImplicitTagsRefused(t, "swapped tags", err, "not the head's tags file")

	outOfOrder := newAclCompileWorld("implicit tag owners order")
	outOfOrder.tag("zeta")
	outOfOrder.tag("alpha")
	input := outOfOrder.input()
	input.AuthFeatures = aclImplicitTagOwnersFeature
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
				return input(aclImplicitTagOwnersFeature)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "a derived atom the compile materializes",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", AclDerivedAtom(AclDerivedAtomMember, world.id("member owner@acme.example").Bytes()))
				compiled := input(aclImplicitTagOwnersFeature | AuthFeatureComputePolicy)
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
				return input(aclImplicitTagOwnersFeature)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "a statement's atom row",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				atomId := AclDerivedAtom(AclDerivedAtomSidecar, world.id("sidecar phone").Bytes())
				world.tagAt("server", atomId)
				world.statements.Atoms = append(world.statements.Atoms, &protocol.AclAtom{Atom: atomId.Bytes()})
				return input(aclImplicitTagOwnersFeature)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "network:*",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", aclNetworkWildcardAtom())
				return input(aclImplicitTagOwnersFeature)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "tag:enclave's atom under another name",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", EnclaveTagAtom())
				return input(aclImplicitTagOwnersFeature)
			},
			want: "conflicts with another selector's atom id",
		},
		{
			name: "an enclave's claim under an ordinary name",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tagAt("server", EnclaveIdTagAtom(enclaveId))
				compiled := input(aclImplicitTagOwnersFeature)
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
				compiled := input(aclImplicitTagOwnersFeature)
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
				compiled := input(aclImplicitTagOwnersFeature)
				compiled.tagClaims = []*bridge.TagClaimRow{{TagId: EnclaveIdTagAtom(enclaveId).Bytes()}}
				return compiled
			},
			want: "no projection in this release",
		},
		{
			name: "an unrelated id",
			build: func(world *aclCompileWorld, input func(AuthFeature) *AclCompileInput) *AclCompileInput {
				world.tag("server")
				world.group("ops")
				return input(aclImplicitTagOwnersFeature)
			},
			want: "no projection in this release",
		},
	} {
		world := newAclCompileWorld("implicit tag owners " + test.name)
		owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
		world.device("laptop", owner)
		input := test.build(world, func(features AuthFeature) *AclCompileInput { return world.implicitTagsInput(t, features) })
		_, err := CompileAcl(input)
		testAclImplicitTagsRefused(t, test.name, err, test.want)
		// the same world without the flag compiles: the classes are checked only for a list
		input.AuthFeatures &^= aclImplicitTagOwnersFeature
		if _, err := CompileAcl(input); err != nil {
			t.Errorf("%s, unflagged: %v", test.name, err)
		}
	}
}

// NewAclCompileInput keeps the tags file as the head holds it, present or absent, and the log's claims, so a flagged
// head built from signed files is refused for the list alone, and the same files unflagged compile.
func TestCompileAclImplicitTagOwnersFromAHead(t *testing.T) {
	net := newTestConfigNet(t)
	tags := testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "mail", AtomId: testConfigId("implicit tag owners mail").Bytes()},
		{Name: "server", AtomId: testConfigId("implicit tag owners server").Bytes()},
	}})
	settings := func(features AuthFeature) []byte {
		return net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{AuthFeatures: uint32(features)})
	}
	claims := []*bridge.TagClaimRow{{TagId: EnclaveTagAtom().Bytes(), Admins: true}}
	for _, test := range []struct {
		name     string
		files    map[string][]byte
		present  bool
		features AuthFeature
		want     string
	}{
		{name: "flagged", files: map[string][]byte{ConfigHeadTagsPath: tags, ConfigHeadServiceSettingsPath: settings(aclImplicitTagOwnersFeature)},
			present: true, features: aclImplicitTagOwnersFeature, want: "no projection in this release"},
		{name: "flagged, no tags file", files: map[string][]byte{ConfigHeadServiceSettingsPath: settings(aclImplicitTagOwnersFeature)},
			features: aclImplicitTagOwnersFeature, want: "no projection in this release"},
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
		_, err = CompileAcl(input)
		if test.want == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		testAclImplicitTagsRefused(t, test.name, err, test.want)
	}
}

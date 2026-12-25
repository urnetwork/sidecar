//go:build !ios_extension && !sidecar_http

// A Team's own roles (owner decisions 909, 911; §7.5, §17.4): their ranges, and their record as every reader takes it and
// a build from before the field keeps it. Synthetic values only.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A role with a range, its id the name's.
func testTeamRole(name string, hostBits uint32, length uint32) *TeamRole {
	return &TeamRole{RoleId: testConfigId("role " + name), Name: name, Group: name, Tag: name, Range: TeamRoleRange{HostBits: hostBits, Length: length}}
}

// Any run of new roles of any sizes gets ranges that are aligned, of the size asked, inside the lower /17, past the
// services' /24 and disjoint, until no room of that size is left, which is so only once none is.
func TestTeamRoleRangesAreDisjointAndLeaveTheServicesAlone(t *testing.T) {
	settings := DefaultTeamRoleSettings()
	for seed := range uint64(40) {
		// seeded, so that a run of roles that fails comes again
		random := rand.New(rand.NewPCG(seed, 911))
		stands := map[uint32]bool{}
		for range random.IntN(4000) {
			stands[0x100+random.Uint32N(bridgeUpperHostBits-0x100)] = true
		}
		held := func(ranged TeamRoleRange) int {
			count := 0
			for hostBits := ranged.HostBits; hostBits <= ranged.last(); hostBits += 1 {
				if stands[hostBits] {
					count += 1
				}
			}
			return count
		}
		roles := []*TeamRole{}
		taken := map[uint32]string{}
		for i := range 140 {
			length := settings.RangeMinLength + random.Uint32N(settings.RangeMaxLength-settings.RangeMinLength+1)
			ranged, err := chooseTeamRoleRange(length, roles, held)
			if err != nil {
				if !errors.Is(err, ErrTeamRoleRange) {
					t.Fatal(err)
				}
				size := uint32(1) << (32 - length)
				for hostBits := size; hostBits < bridgeUpperHostBits; hostBits += size {
					if (TeamRoleRange{HostBits: hostBits, Length: length}).checkBeside(roles, settings) == nil {
						t.Fatalf("seed %d: a /%d is refused while %d is free", seed, length, hostBits)
					}
				}
				continue
			}
			name := "role-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
			role := testTeamRole(name, ranged.HostBits, ranged.Length)
			if ranged.Length != length || ranged.HostBits&^bridgePrefixMask(length) != 0 || ranged.HostBits < 0x100 || bridgeUpperHostBits <= ranged.last() {
				t.Fatalf("seed %d: %s holds %+v for a /%d", seed, name, ranged, length)
			}
			for hostBits := ranged.HostBits; hostBits <= ranged.last(); hostBits += 1 {
				if other, held := taken[hostBits]; held {
					t.Fatalf("seed %d: %d is %s's and %s's", seed, hostBits, other, name)
				}
				taken[hostBits] = name
			}
			roles = append(roles, role)
			if err := role.checkBeside(roles[:len(roles)-1], settings); err != nil {
				t.Fatalf("seed %d: %s: %v", seed, name, err)
			}
		}
	}
}

// A new role's range has room around it, since a full one only grows around the devices that stand in it: every role of
// a team grows to the largest a role may hold with all the others standing, until the lower /17 has no such room left,
// and the next takes the largest that is.
func TestANewRolesRangeHasRoomToGrow(t *testing.T) {
	settings := DefaultTeamRoleSettings()
	nobody := func(TeamRoleRange) int { return 0 }
	roles := []*TeamRole{}
	for i, want := range []TeamRoleRange{
		{HostBits: 0x1000, Length: 24}, {HostBits: 0x2000, Length: 24}, {HostBits: 0x3000, Length: 24}, {HostBits: 0x4000, Length: 24},
		{HostBits: 0x5000, Length: 24}, {HostBits: 0x6000, Length: 24}, {HostBits: 0x7000, Length: 24},
		// past the services' /24, where no /20 fits, and then beside a role that may grow no more to a /20
		{HostBits: 0x0800, Length: 24}, {HostBits: 0x1800, Length: 24},
	} {
		if i == 7 {
			for _, role := range roles {
				if at := role.Range.growsTo(slices.DeleteFunc(slices.Clone(roles), func(other *TeamRole) bool { return other == role }), settings); at != settings.RangeMinLength {
					t.Errorf("%s grows to a /%d, not a /%d", role.Name, at, settings.RangeMinLength)
				}
			}
		}
		ranged, err := chooseTeamRoleRange(settings.RangeDefaultLength, roles, nobody)
		if err != nil || ranged != want {
			t.Fatalf("role %d takes %+v, not %+v: %v", i, ranged, want, err)
		}
		roles = append(roles, testTeamRole("role-"+string(rune('a'+i)), ranged.HostBits, ranged.Length))
	}
	// where devices stand counts before the room: they would stand in a range that is not their role's
	stands := func(ranged TeamRoleRange) int {
		if ranged.HostBits < 0x7300 {
			return 1
		}
		return 0
	}
	if ranged, err := chooseTeamRoleRange(settings.RangeDefaultLength, nil, stands); err != nil || ranged != (TeamRoleRange{HostBits: 0x7300, Length: 24}) {
		t.Errorf("beside devices a role takes %+v: %v", ranged, err)
	}
}

// A role whose range its admin never named can grow to a /20 around its devices, as long as the block has room for that: the
// services' /24 stands in the way of the range next to it, and roles side by side in each other's.
func TestADefaultRoleRangeHasRoomToGrow(t *testing.T) {
	settings := DefaultTeamRoleSettings()
	nobody := func(TeamRoleRange) int { return 0 }
	// the /20s of the lower /17 beside the one that holds the services' /24
	roomy := int(bridgeUpperHostBits>>(32-settings.RangeMinLength)) - 1
	roles := []*TeamRole{}
	for i := range roomy + 1 {
		ranged, err := chooseTeamRoleRange(settings.RangeDefaultLength, roles, nobody)
		if err != nil {
			t.Fatal(err)
		}
		grown := TeamRoleRange{HostBits: ranged.HostBits & bridgePrefixMask(settings.RangeMinLength), Length: settings.RangeMinLength}
		if err := grown.checkBeside(roles, settings); (err == nil) != (i < roomy) {
			t.Errorf("role %d at %+v grown to a /%d: %v", i, ranged, settings.RangeMinLength, err)
		}
		roles = append(roles, testTeamRole(fmt.Sprintf("role-%d", i), ranged.HostBits, ranged.Length))
	}
	// a range where fewer stand comes before one with more room
	stands := func(ranged TeamRoleRange) int {
		if ranged.HostBits == 0x100 {
			return 0
		}
		return 1
	}
	if ranged, err := chooseTeamRoleRange(settings.RangeDefaultLength, nil, stands); err != nil || ranged.HostBits != 0x100 {
		t.Errorf("the one range where nobody stands is passed over for %+v, %v", ranged, err)
	}
}

// Each broken rule of a role is refused in words that say which, and a reader leaves out exactly the rows that break
// one against the rows before them, in every reader alike.
func TestTeamRoleRulesAreRefusedInWords(t *testing.T) {
	settings := DefaultTeamRoleSettings()
	builders := testTeamRole("builders", 0x1000, 22)
	edited := func(edit func(role *TeamRole)) *TeamRole {
		role := testTeamRole("contractors", 0x2000, 24)
		edit(role)
		return role
	}
	for _, broken := range []struct {
		role *TeamRole
		want error
		says string
	}{
		{role: edited(func(role *TeamRole) { role.Range.Length = 25 }), want: ErrTeamRoleRange, says: "/24 to a /20"},
		{role: edited(func(role *TeamRole) { role.Range = TeamRoleRange{HostBits: 0x2000, Length: 19} }), want: ErrTeamRoleRange, says: "/24 to a /20"},
		{role: edited(func(role *TeamRole) { role.Range = TeamRoleRange{HostBits: 0x2100, Length: 23} }), want: ErrTeamRoleRange, says: "first address"},
		{role: edited(func(role *TeamRole) { role.Range.HostBits = 0x8000 }), want: ErrTeamRoleRange, says: "lower half"},
		{role: edited(func(role *TeamRole) { role.Range.HostBits = 0 }), want: ErrTeamRoleRange, says: "services"},
		{role: edited(func(role *TeamRole) { role.Range = TeamRoleRange{HostBits: 0, Length: 20} }), want: ErrTeamRoleRange, says: "services"},
		{role: edited(func(role *TeamRole) { role.Range.HostBits = 0x1300 }), want: ErrTeamRoleRange, says: "builders"},
		{role: edited(func(role *TeamRole) { role.Range = TeamRoleRange{HostBits: 0x1000, Length: 20} }), want: ErrTeamRoleRange, says: "builders"},
		{role: edited(func(role *TeamRole) { role.Name = "Contractors" }), want: ErrTeamRoleName, says: "lowercase"},
		{role: edited(func(role *TeamRole) { role.Name = "" }), want: ErrTeamRoleName, says: "lowercase"},
		{role: edited(func(role *TeamRole) { role.Name = strings.Repeat("a", 51) }), want: ErrTeamRoleName, says: "1 to 50"},
		{role: edited(func(role *TeamRole) { role.Name = "network-admin" }), want: ErrTeamRoleName, says: "built-in"},
		{role: edited(func(role *TeamRole) { role.Name = "builders" }), want: ErrTeamRoleName, says: "has a role builders"},
		{role: edited(func(role *TeamRole) { role.Group = "builders" }), want: ErrTeamRoleName, says: "group:builders"},
		{role: edited(func(role *TeamRole) { role.Tag = "builders" }), want: ErrTeamRoleName, says: "tag:builders"},
		{role: edited(func(role *TeamRole) { role.Tag = "sidecar" }), want: ErrTeamRoleName, says: "tag:sidecar"},
		{role: edited(func(role *TeamRole) { role.Tag = "enclave-1" }), want: ErrTeamRoleName, says: "tag:enclave-1"},
		// a device with this one is a mail indexer, whatever the rules say (acl_kind.go)
		{role: edited(func(role *TeamRole) { role.Tag = aclMailIndexerTag }), want: ErrTeamRoleName, says: "tag:mail"},
		{role: edited(func(role *TeamRole) { role.Group = "a b" }), want: ErrTeamRoleName, says: "identity provider"},
		{role: edited(func(role *TeamRole) { role.RoleId = Id{} }), want: ErrTeamRoleName, says: "id"},
		{role: edited(func(role *TeamRole) { role.ManagementRole = bridge.MemberRole_MEMBER_ROLE_MEMBER }), want: ErrTeamRoleName, says: "management"},
		{role: edited(func(role *TeamRole) { role.ManagementRole = 99 }), want: ErrTeamRoleName, says: "management"},
	} {
		err := broken.role.checkBeside([]*TeamRole{builders}, settings)
		if !errors.Is(err, broken.want) || !strings.Contains(err.Error(), broken.says) {
			t.Errorf("%+v: %v, want %q", broken.role, err, broken.says)
		}
		read := TeamRolesOf(&protocol.ServiceSettings{TeamRoles: []*protocol.TeamRole{
			builders.wire(), broken.role.wire(), testTeamRole("auditors-abroad", 0x3000, 24).wire(),
		}})
		if len(read) != 2 || read[0].Name != "builders" || read[1].Name != "auditors-abroad" {
			t.Errorf("%+v: readers hold %d roles", broken.role, len(read))
		}
	}
	provider := edited(func(role *TeamRole) {
		role.Group, role.ManagementRole = "contractors@acme.example", bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN
	})
	if err := provider.checkBeside([]*TeamRole{builders}, settings); err != nil {
		t.Error(err)
	}
	if read := TeamRolesOf(&protocol.ServiceSettings{TeamRoles: []*protocol.TeamRole{provider.wire()}}); len(read) != 1 || *read[0] != *provider {
		t.Errorf("the record reads as %+v", read)
	}
}

// A build from before the field reads settings that hold roles as it read them before, compiles the same rows from the
// head, so it stays on every base, and keeps the roles through a save of its own.
func TestABuildFromBeforeTeamRolesKeepsThem(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(protocol.File_protocol_config_proto)
	for _, message := range file.GetMessageType() {
		if message.GetName() == "ServiceSettings" {
			message.Field = slices.DeleteFunc(message.Field, func(field *descriptorpb.FieldDescriptorProto) bool { return field.GetName() == "team_roles" })
		}
	}
	older, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	// with a row neither build takes between two that this one does
	settings := &protocol.ServiceSettings{WitnessBoundHours: 48, TeamRoles: []*protocol.TeamRole{
		testTeamRole("builders", 0x1000, 22).wire(), {Name: "builders", RangeLength: 19, ManagementRole: 99}, testTeamRole("contractors", 0x2000, 24).wire(),
	}}
	olderSettings := dynamicpb.NewMessage(older.Messages().ByName("ServiceSettings"))
	if err := proto.Unmarshal(testConfigMarshal(t, settings), olderSettings); err != nil {
		t.Fatal(err)
	}
	mailStrict := olderSettings.Descriptor().Fields().ByName("mail_strict")
	olderSettings.Set(mailStrict, protoreflect.ValueOfBool(true))
	saved := &protocol.ServiceSettings{}
	if err := proto.Unmarshal(testConfigMarshal(t, olderSettings), saved); err != nil {
		t.Fatal(err)
	}
	if roles := TeamRolesOf(saved); len(roles) != 2 || roles[0].Name != "builders" || roles[1].Name != "contractors" || !saved.GetMailStrict() || saved.GetWitnessBoundHours() != 48 || len(saved.GetTeamRoles()) != 3 {
		t.Fatalf("after an older build's save: %v", saved)
	}

	net := newTestConfigNet(t)
	registerTestConfigAclCompiler(t)
	rowsWith := func(settings *protocol.ServiceSettings) []byte {
		head, err := testConfigHead(t, net).WithFile(ConfigHeadServiceSettingsPath, net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := CompileProjectionRows(head, ConfigCompileRowsOf(net.log.State()))
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if !bytes.Equal(rowsWith(settings), rowsWith(&protocol.ServiceSettings{WitnessBoundHours: 48})) {
		t.Fatal("the rows differ with the roles, so an older reader would leave the base")
	}
}

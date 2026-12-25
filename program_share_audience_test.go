//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One share's versions, as a test writes them: the first under an approval, each later one over the one it names.
type testProgramShareLine struct {
	share    *protocol.ProgramShareBody
	versions []*programShareVersion
}

// A line whose first version says audience, written under an approval.
func newTestProgramShareLine(audience uint32) *testProgramShareLine {
	line := &testProgramShareLine{share: &protocol.ProgramShareBody{
		ShareId: NewId().Bytes(), ProgramId: NewId().Bytes(), Host: "programs-xzc4wjqf", Piece: ProgramSharePieceWhole,
		AgentxSha256: bytes.Repeat([]byte{7}, 32), AgentxSize: 9, BlobEntryIds: [][]byte{NewId().Bytes()}, CreatedMillis: 1,
	}}
	line.write(nil, audience, func(body *protocol.ProgramShareBody) {}).actionId = bytes.Repeat([]byte{3}, 32)
	return line
}

// A version over prior that says audience, the person's own act, changed by change.
func (self *testProgramShareLine) write(prior *programShareVersion, audience uint32, change func(body *protocol.ProgramShareBody)) *programShareVersion {
	body := proto.Clone(self.share).(*protocol.ProgramShareBody)
	body.Audience = audience
	if prior != nil {
		body.Replaces = prior.entryId.Bytes()
	}
	change(body)
	version := &programShareVersion{entryId: NewId(), body: body}
	self.versions = append(self.versions, version)
	return version
}

// Every order of versions.
func testProgramShareOrders(versions []*programShareVersion) [][]*programShareVersion {
	if len(versions) <= 1 {
		return [][]*programShareVersion{versions}
	}
	orders := [][]*programShareVersion{}
	for index := range versions {
		rest := append(append([]*programShareVersion{}, versions[:index]...), versions[index+1:]...)
		for _, order := range testProgramShareOrders(rest) {
			orders = append(orders, append([]*programShareVersion{versions[index]}, order...))
		}
	}
	return orders
}

// What a share's versions read as together: any URnetwork account only while each says so and the first was written
// under an approval; a single version that says anything else, or nothing, makes it the members' for good, whatever
// order the versions come in and whichever of the member's devices wrote them; a revocation in any of them ends it.
func TestProgramShareLineGivesTheNarrowestAudience(t *testing.T) {
	const accounts, members = ProgramShareAudienceAnyone, ProgramShareAudienceTeam
	same := func(body *protocol.ProgramShareBody) {}
	revoked := func(body *protocol.ProgramShareBody) { body.RevokedMillis = 2 }
	for _, test := range []struct {
		label string
		write func() *testProgramShareLine
		// 0 for a share served to no one
		want uint32
	}{
		{label: "approved for any account", write: func() *testProgramShareLine { return newTestProgramShareLine(accounts) }, want: accounts},
		{label: "approved for the members", write: func() *testProgramShareLine { return newTestProgramShareLine(members) }, want: members},
		{label: "written before the field", write: func() *testProgramShareLine { return newTestProgramShareLine(0) }, want: members},
		{label: "a value no version of this names", write: func() *testProgramShareLine { return newTestProgramShareLine(3) }, want: members},
		{label: "any account with no approval behind it", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.versions[0].actionId = nil
			return line
		}, want: members},
		{label: "rewritten as it was", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], accounts, same)
			return line
		}, want: accounts},
		{label: "narrowed", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], members, same)
			return line
		}, want: members},
		{label: "rewritten by a device that drops the field", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], 0, same)
			return line
		}, want: members},
		{label: "narrowed, then written wide again", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.write(line.versions[0], members, same), accounts, same)
			return line
		}, want: members},
		{label: "the members' share written wide, with no approval", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(members)
			line.write(line.versions[0], accounts, same)
			return line
		}, want: members},
		{label: "the members' share written wide under another approval", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(members)
			line.write(line.versions[0], accounts, same).actionId = bytes.Repeat([]byte{4}, 32)
			return line
		}, want: members},
		{label: "narrowed by two devices apart", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], members, same)
			line.write(line.versions[0], members, same)
			return line
		}, want: members},
		{label: "narrowed by one device and rewritten wide by another", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], members, same)
			line.write(line.versions[0], accounts, same)
			return line
		}, want: members},
		{label: "rewritten wide by two devices apart", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], accounts, same)
			line.write(line.versions[0], accounts, same)
			return line
		}, want: members},
		{label: "narrowed by one device and revoked by another", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], members, same)
			line.write(line.versions[0], accounts, revoked)
			return line
		}, want: 0},
		{label: "narrowed, then revoked", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.write(line.versions[0], members, same), members, revoked)
			return line
		}, want: 0},
		{label: "two devices apart, one with another file", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(line.versions[0], members, same)
			line.write(line.versions[0], members, func(body *protocol.ProgramShareBody) { body.AgentxSha256 = bytes.Repeat([]byte{8}, 32) })
			return line
		}, want: 0},
		{label: "two first versions", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(nil, members, same)
			return line
		}, want: 0},
		{label: "a version over one that did not come", write: func() *testProgramShareLine {
			line := newTestProgramShareLine(accounts)
			line.write(&programShareVersion{entryId: NewId()}, accounts, same)
			return line
		}, want: 0},
	} {
		line := test.write()
		other := newTestProgramShareLine(accounts)
		var served Id
		for _, versions := range testProgramShareOrders(append(append([]*programShareVersion{}, line.versions...), other.versions...)) {
			heads, err := programCommunityActiveShares(versions)
			if err != nil {
				t.Fatalf("%s: %v", test.label, err)
			}
			got, version := uint32(0), Id{}
			for _, head := range heads {
				switch {
				case bytes.Equal(head.version.body.GetShareId(), line.share.GetShareId()):
					got, version = head.audience, head.version.entryId
				case head.audience != accounts:
					t.Errorf("%s: another share reads as %d", test.label, head.audience)
				}
			}
			if got != test.want || (served != (Id{}) && served != version) {
				t.Errorf("%s: audience %d by version %s, want %d by %s", test.label, got, version, test.want, served)
			}
			served = version
		}
	}
	// a version of another share over this one's belongs to neither line
	line, other := newTestProgramShareLine(accounts), newTestProgramShareLine(accounts)
	other.write(line.versions[0], accounts, same)
	if heads, err := programCommunityActiveShares(append(line.versions, other.versions...)); err != nil || len(heads) != 0 {
		t.Errorf("a version over another share's: %d served, %v", len(heads), err)
	}
}

// A device that does not know the field keeps it through a rewrite, since the wire keeps a field it does not know, or
// writes a body without it, which reads as the members'. Neither writes any account where the share said members.
func TestProgramShareAudienceSurvivesAnOlderDevice(t *testing.T) {
	encoded, err := proto.Marshal(&protocol.ProgramShareBody{ShareId: []byte{1}, RevokedMillis: 0, Audience: ProgramShareAudienceAnyone})
	if err != nil {
		t.Fatal(err)
	}
	const field = protowire.Number(13)
	stripped := []byte{}
	for rest := encoded; len(rest) != 0; {
		number, kind, size := protowire.ConsumeField(rest)
		if size < 0 {
			t.Fatal(protowire.ParseError(size))
		}
		if _ = kind; number != field {
			stripped = append(stripped, rest[:size]...)
		}
		rest = rest[size:]
	}
	if len(stripped) == len(encoded) {
		t.Fatal("the audience is not field 13")
	}
	body := &protocol.ProgramShareBody{}
	if err := proto.Unmarshal(stripped, body); err != nil || body.GetAudience() == ProgramShareAudienceAnyone {
		t.Fatalf("a body without the field: %v, %v", body, err)
	}
	if audience, err := programShareAudienceOf(""); err != nil || audience != ProgramShareAudienceTeam {
		t.Errorf("a review that names no audience: %d, %v", audience, err)
	}
	for _, audience := range []uint32{0, ProgramShareAudienceTeam, 3} {
		if programShareAudienceName(audience) != ProgramShareAudienceNameTeam {
			t.Errorf("audience %d is named %s", audience, programShareAudienceName(audience))
		}
	}
}

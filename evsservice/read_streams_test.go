// EVS1-M6-01's server tests on T2's fakes, through the engine's guard: a streams read refuses any other field beside
// its refs, more refs than its bound, a ref named twice, and a repo that is not record-class, each 400 INVALID before
// anything is read past the repo; and the moved listing reads only the refs past the value and those the hash lacks,
// or every ref with all set for a value past the sequence or an unreadable sequence or hash. The streams
// read end to end, its versions, more and the budget, runs through the client on record_evs_test.go's world
// (evs_streams_test.go at the root).

package evsservice

import (
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestReadStreamsRefusesItsShape(t *testing.T) {
	fixture := newPushFixture(t, nil)
	token := fixture.token(fixture.check.signerId)
	refs := []*protocol.EvsReadRef{{RefId: sidecar.NewId().Bytes()}}
	tooMany := []*protocol.EvsReadRef{}
	for range fixture.settings.ReadStreamRefMaxCount + 1 {
		tooMany = append(tooMany, &protocol.EvsReadRef{RefId: sidecar.NewId().Bytes()})
	}
	twice := []*protocol.EvsReadRef{refs[0], refs[0]}
	for name, request := range map[string]*protocol.EvsReadRequest{
		"a ref_id beside refs": {RefId: sidecar.NewId().Bytes(), Refs: refs},
		"a path beside refs":   {Refs: refs, Paths: []*protocol.EvsReadPath{{}}},
		"a slot beside refs":   {Refs: refs, SlotIds: [][]byte{make([]byte, 16)}},
		"past the bound":       {Refs: tooMany},
		"a ref named twice":    {Refs: twice},
		"a ref of 3 bytes":     {Refs: []*protocol.EvsReadRef{{RefId: []byte{1, 2, 3}}}},
		// the fixture's repo is general, whose refs are no streams
		"a general repo": {Refs: refs},
	} {
		recorder := fixture.call(token, http.MethodPost, "/read", request)
		if recorder.Code != http.StatusBadRequest || refusalOf(t, recorder).GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_INVALID {
			t.Errorf("%s: status %d (%s)", name, recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
}

// The moved form reads heads with a newer or missing sequence or a changed or unavailable ETag. A cursor
// that cannot be checked needs every ref.
func TestMovedRefsCandidates(t *testing.T) {
	a, b, c := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	refIds := []sidecar.Id{a, b, c}
	cached := map[sidecar.Id]cachedRefHead{
		a: {version: 1, pushSequence: 10, etag: "a"},
		b: {version: 1, pushSequence: 20, etag: "b"},
		c: {version: 1, pushSequence: 30, etag: "c"},
	}
	etags := map[sidecar.Id]string{a: "a", b: "b", c: "c"}
	cases := []struct {
		name         string
		movedAfter   uint64
		sequence     uint64
		sequenceRead bool
		cached       map[sidecar.Id]cachedRefHead
		hashRead     bool
		etags        map[sidecar.Id]string
		want         []sidecar.Id
		all          bool
	}{
		{name: "past 15", movedAfter: 15, sequence: 30, sequenceRead: true, cached: cached, hashRead: true, etags: etags, want: []sidecar.Id{b, c}},
		{name: "past the newest", movedAfter: 30, sequence: 30, sequenceRead: true, cached: cached, hashRead: true, etags: etags},
		{name: "past the sequence, a restart's", movedAfter: 31, sequence: 30, sequenceRead: true, cached: cached, hashRead: true, etags: etags, want: refIds, all: true},
		{name: "no sequence read", movedAfter: 15, cached: cached, hashRead: true, etags: etags, want: refIds, all: true},
		{name: "no hash read", movedAfter: 15, sequence: 30, sequenceRead: true, etags: etags, want: refIds, all: true},
		{name: "a ref the hash lacks", movedAfter: 30, sequence: 30, sequenceRead: true, cached: map[sidecar.Id]cachedRefHead{a: cached[a], b: cached[b]}, hashRead: true, etags: etags, want: []sidecar.Id{c}},
		{name: "an older ref with a different ETag", movedAfter: 15, sequence: 30, sequenceRead: true, cached: cached, hashRead: true, etags: map[sidecar.Id]string{a: "new a", b: "b", c: "c"}, want: refIds},
		{name: "at the watermark with a different ETag", movedAfter: 30, sequence: 30, sequenceRead: true, cached: cached, hashRead: true, etags: map[sidecar.Id]string{a: "new a", b: "b", c: "c"}, want: []sidecar.Id{a}},
		{name: "no ETag for an older ref", movedAfter: 30, sequence: 30, sequenceRead: true, cached: cached, hashRead: true, etags: map[sidecar.Id]string{a: "a", b: "b"}, want: []sidecar.Id{c}},
	}
	for _, c := range cases {
		candidates, all := movedRefCandidates(c.movedAfter, c.sequence, c.sequenceRead, c.cached, c.hashRead, refIds, c.etags)
		if all != c.all || !slices.Equal(candidates, c.want) {
			t.Errorf("%s: %v, all %t", c.name, candidates, all)
		}
	}
	if value, ok := parseMovedAfter("15"); !ok || value != 15 {
		t.Errorf("15 parses as %d, %t", value, ok)
	}
	for _, bad := range []string{"fifteen", "", "-1", "18446744073709551616"} {
		if _, ok := parseMovedAfter(bad); ok {
			t.Errorf("%q parses", bad)
		}
	}
}

//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A forged base that api stored under an older release stops the load of that network's log: every base after the first
// one kept is compared again, whether the log is kept from entry 1 or only from an earlier base on. The refusal names
// the device that signed it, and the same log without it loads.
func TestALoadStopsAtAForgedBaseStoredBefore(t *testing.T) {
	world := newTestRefusedBaseWorld(t)
	net := world.net
	base := net.n
	net.admitMember(net.owner, testConfigId("later"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	honest := net.n
	forgedAt := world.forge()
	for _, from := range []uint64{1, base} {
		cluster := newMemoryBlobCluster()
		put := func(key string, body []byte) {
			if _, err := cluster.PutIfNoneMatch(t.Context(), key, body, nil); err != nil {
				t.Fatal(err)
			}
		}
		put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
		for n := from; n <= honest; n += 1 {
			put(ConfigEntryKey(net.networkId, n), net.entries[n-1])
		}
		for digest, rows := range net.source.rows {
			put(ConfigRowsKey(net.networkId, digest[:]), rows)
		}
		load := func() (*ConfigState, error) {
			settings := DefaultConfigSequencerSettings()
			settings.Verifier = testConfigLogSettings()
			return NewConfigSequencer(cluster, settings, nil).State(t.Context(), net.networkId)
		}
		if state, err := load(); err != nil || state.Pin().GetVersion() != honest {
			t.Fatalf("kept from %d: without the forged base: %v", from, err)
		}
		put(ConfigEntryKey(net.networkId, forgedAt), world.forged)
		state, err := load()
		fork := &ConfigForkError{}
		if state != nil || !errors.As(err, &fork) || fork.N != forgedAt || !fork.RefusedBase ||
			fork.BaseSignerId == nil || *fork.BaseSignerId != world.itAdmin.sidecarId {
			t.Errorf("kept from %d: the load answers %v, %v", from, state.Pin(), err)
		}
	}
}

// No second row hides behind the first: each kind's rows are held to the log's in number and order, and the log's own
// never name one thing twice.
func TestABaseNamesNothingTwice(t *testing.T) {
	net := newTestConfigNet(t)
	net.consentedMember("a member")
	folded := net.log.State().Rows()
	held := ConfigCompileRowsOf(net.log.State())
	check := func(label string, change func(rows *bridge.ProjectionRows)) {
		rows := proto.Clone(folded).(*bridge.ProjectionRows)
		change(rows)
		err := configCheckLogPart(testConfigMarshal(t, rows), held)
		if (err == nil) != (label == "") {
			t.Errorf("%q: %v", label, err)
		}
	}
	check("", func(rows *bridge.ProjectionRows) {})
	check("a member twice", func(rows *bridge.ProjectionRows) { rows.Members = append(rows.Members, rows.Members[0]) })
	check("a member twice, first with another role", func(rows *bridge.ProjectionRows) {
		other := proto.Clone(rows.Members[0]).(*bridge.MemberRow)
		other.Role = bridge.MemberRole_MEMBER_ROLE_AUDITOR
		rows.Members = append([]*bridge.MemberRow{other}, rows.Members...)
	})
	check("a device twice", func(rows *bridge.ProjectionRows) { rows.Sidecars = append(rows.Sidecars, rows.Sidecars[0]) })
	check("a ring entry twice", func(rows *bridge.ProjectionRows) { rows.Ring = append(rows.Ring, rows.Ring[0]) })
	check("a key that isn't the log's", func(rows *bridge.ProjectionRows) {
		digest := sha256.Sum256([]byte("key"))
		rows.RegisteredKeys = append(rows.RegisteredKeys, &bridge.KeyRow{KeyId: digest[:]})
	})
	held.Members = append(held.Members, held.Members[0])
	if _, err := configLogPart(held); !errors.Is(err, ErrConfigRowsMalformed) {
		t.Errorf("the log's own rows name a member twice: %v", err)
	}
}

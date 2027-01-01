// What a first start costs: the replay of a long log's records (config_records_replay.go), its time and its heap.

package sidecar

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The first count records are replayed. The final base is one more entry.
// Among the standing devices, people's own devices let in short-lived ones, ticks take them away, an
// admin's device removes one now and then, and a base folds every 500 entries and at the end. Whoever signs is known.
func newTestConfigLongLog(t testing.TB, count int, standing int) *testConfigNet {
	net := newTestConfigNet(t)
	push := func(entryBytes []byte) {
		if verdict := net.push(entryBytes); !verdict.Accepted() {
			t.Fatalf("entry %d: %v", verdict.Pin.GetVersion(), verdict.Refusal)
		}
		// only the newest state folds
		delete(net.statesAt, net.n-1)
		delete(net.verdicts, net.n-600)
	}
	configVersion := uint64(1)
	fold := func() {
		configVersion += 1
		push(net.makeBase(net.owner, net.log.State().Rows(), net.n, configVersion, net.log.State().threshold))
	}
	statement := func(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) {
		push(net.makeEntry(bridge.AuthEntryKindStatement, net.sign(signer, signedType, body)))
	}
	members := []testConfigDevice{}
	for i := range 20 {
		_, first := net.consentedMember(fmt.Sprintf("long log member %d", i))
		members = append(members, first)
	}
	for i := len(members); i < standing; i += 1 {
		device := net.device(fmt.Sprintf("long log device %d", i), members[i%len(members)].memberId)
		statement(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, 0))
		if net.n%500 == 499 {
			fold()
		}
	}
	// Each retired device leaves a row. Keep at most 5,000 of them so the
	// base still fits the wire limit. In the 100,000-record run one pair in
	// ten turns over a device. The others rotate an admin and tick, keeping
	// a signed statement in each pair without accumulating more rows.
	turnoverEvery := (count + 9_999) / 10_000
	retired := 0
	tick := func() {
		push(net.makeEntry(bridge.AuthEntryKindTick, testConfigMarshal(t, &bridge.ApiTick{})))
	}
	// Keep admission and retirement together. If just one record fits before
	// a checkpoint or the end, use a tick with no devices to retire.
	for pair := 0; int(net.n) < count; {
		if net.n%500 == 499 {
			fold()
			continue
		}
		if net.n%500 == 498 || int(net.n)+1 == count {
			tick()
			continue
		}
		pair++
		if (pair-1)%turnoverEvery != 0 {
			statement(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()},
				Admins: [][]byte{members[pair%len(members)].memberId.Bytes()},
			})
			tick()
			continue
		}
		owner := members[retired%len(members)]
		device := net.device(fmt.Sprintf("long log worker %d", retired), owner.memberId)
		statement(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, true, net.timeMs+60*60*1000, 0))
		if retired%8 == 0 {
			statement(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		} else {
			push(net.makeEntry(bridge.AuthEntryKindTick, testConfigMarshal(t, &bridge.ApiTick{ReapedSidecarIds: [][]byte{device.sidecarId.Bytes()}})))
		}
		retired++
	}
	if int(net.n) != count {
		t.Fatalf("prepared %d records for a replay of %d", net.n, count)
	}
	fold()
	return net
}

// The replay's time, the most heap it had beside what a start at the newest base holds anyway, and the most of it that
// stayed after a collection. The start takes the log as api cuts it, and the head's records alone reach to the Genesis.
func BenchmarkConfigRecordsReplay(b *testing.B) {
	for _, size := range []struct{ records, standing int }{{records: 1_000, standing: 200}, {records: 10_000, standing: 200}, {records: 10_000, standing: 2_000}, {records: 100_000, standing: 200}} {
		var net *testConfigNet
		for _, small := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d records, %d devices, small %t", size.records, size.standing, small), func(b *testing.B) {
				if testing.Short() && 10_000 < size.records {
					b.Skip("long")
				}
				if net == nil {
					net = newTestConfigLongLog(b, size.records, size.standing)
				}
				held := net.entries[net.log.State().RetentionPoint()-1:]
				if small {
					// a slow phone's app: one thread, and 10 MiB beside what it holds when the replay begins
					defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
					defer debug.SetMemoryLimit(debug.SetMemoryLimit(-1))
				}
				starts := func(every uint64, collect bool) uint64 {
					first, most := uint64(0), uint64(0)
					source := net.recordsSource()
					source.progress = func(done uint64, total uint64) {
						if done%every != 0 && done != configRecordsReplayStep {
							return
						}
						if !collect {
							b.StopTimer()
							defer b.StartTimer()
						}
						if done == configRecordsReplayStep {
							debug.FreeOSMemory()
						} else if collect {
							runtime.GC()
						}
						during := runtime.MemStats{}
						runtime.ReadMemStats(&during)
						if done == configRecordsReplayStep {
							first = during.HeapAlloc
							if small {
								debug.SetMemoryLimit(int64(during.Sys-during.HeapReleased) + 10*1024*1024)
							}
						}
						most = max(most, during.HeapAlloc-min(during.HeapAlloc, first))
					}
					if _, err := net.startsAt(source, held); err != nil {
						b.Fatal(err)
					}
					return most
				}
				peak := uint64(0)
				b.ResetTimer()
				for range b.N {
					peak = max(peak, starts(configRecordsReplayStep, false))
				}
				b.StopTimer()
				b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/float64(size.records), "µs/record")
				b.ReportMetric(float64(peak)/(1024*1024), "peak-MiB")
				elapsed := b.Elapsed()
				live := starts(8*configRecordsReplayStep, true)
				if b.Elapsed() != elapsed {
					b.Fatal("heap sampling changed the timed replay")
				}
				b.ReportMetric(float64(live)/(1024*1024), "live-MiB")
			})
		}
	}
}

// One signature of an entry checked, the least a record that carries one costs.
func BenchmarkConfigRecordsSignature(b *testing.B) {
	net := newTestConfigNet(b)
	member, _ := net.consentedMember("signature cost")
	signedType := bridge.SignedType_SIGNED_SIDECAR_ADMIT
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(net.sign(net.owner, signedType, net.admission(net.device("signature cost second", member), nil, false, 0, 0)), signed); err != nil {
		b.Fatal(err)
	}
	purpose, _ := ConfigStatementPurpose(signedType)
	for b.Loop() {
		if err := bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgDouble, net.owner.publicKey()); err != nil {
			b.Fatal(err)
		}
	}
}

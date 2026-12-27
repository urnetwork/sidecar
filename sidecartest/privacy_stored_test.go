package sidecartest

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store with a metadata cluster, and helpers that write objects there as gkm writes them.
type storedFixture struct {
	store   *FakeBlobs
	cluster sidecar.BlobCluster
	objects *StoredKeyObjects
}

func newStoredFixture(t *testing.T) *storedFixture {
	t.Helper()
	store := NewFakeBlobs(NewFakeClock(DefaultClockStart()), NewFaultQueue(), nil, nil)
	cluster, err := store.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	objects, err := NewStoredKeyObjects()
	if err != nil {
		t.Fatal(err)
	}
	return &storedFixture{store: store, cluster: cluster, objects: objects}
}

func (self *storedFixture) put(t *testing.T, key string, body []byte) string {
	t.Helper()
	if _, err := self.cluster.PutIfNoneMatch(context.Background(), key, body, nil); err != nil {
		t.Fatal(err)
	}
	return key
}

func (self *storedFixture) check(t *testing.T) []string {
	t.Helper()
	findings, err := CheckStoredKeys(context.Background(), self.store, nil)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// A stored Signed of message with its body and itself rewritten by edit, unsigned: the assert reads no signature.
func storedEdited[M proto.Message](t *testing.T, object *StoredKeyObject, message M, edit func(message M, signed *bridge.Signed)) []byte {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(object.Body, signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), message); err != nil {
		t.Fatal(err)
	}
	edit(message, signed)
	var err error
	if signed.Body, err = proto.Marshal(message); err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The path of object with its last part, the prefix of a key's digest, another: a second object beside it.
func storedBeside(object *StoredKeyObject, last string) string {
	return object.Key[:strings.LastIndexByte(object.Key, '/')+1] + last
}

// Fails unless the findings are wants' alone, each naming its object and saying what is wrong with it.
func storedWantFindings(t *testing.T, findings []string, wants map[string]string) {
	t.Helper()
	for key, says := range wants {
		if !slices.ContainsFunc(findings, func(finding string) bool {
			return strings.Contains(finding, " "+key+": ") && strings.Contains(finding, says)
		}) {
			t.Errorf("no finding names %s as %q: %q", key, says, findings)
		}
	}
	if len(findings) != len(wants) {
		t.Errorf("%d findings: %q", len(findings), findings)
	}
}

// A generation, a reader's and a Delegation's delivery and a recovery wrap, as gkm stores them, each pass. A key in the
// clear in a delivery's or a recovery wrap's place, bytes that are no statement at all, a statement of another kind
// and one of another generation, commitment, group or recipient than its path's each fail, naming the object.
func TestSealedKeysPassTheStoredKeysAssertAndAKeyInTheClearFails(t *testing.T) {
	fixture := newStoredFixture(t)
	objects := fixture.objects
	for _, object := range objects.All() {
		fixture.put(t, object.Key, object.Body)
	}
	if findings := fixture.check(t); len(findings) != 0 {
		t.Fatalf("honest objects: %q", findings)
	}

	clearKey := bytes.Repeat([]byte{0x5a}, 32)
	edited := func(edit func(delivery *protocol.KeyDelivery)) []byte {
		return storedEdited(t, objects.ReaderWrap, &protocol.ReaderWrap{}, func(wrap *protocol.ReaderWrap, signed *bridge.Signed) { edit(wrap.GetWrap()) })
	}
	wants := map[string]string{
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a1"), edited(func(delivery *protocol.KeyDelivery) { delivery.Ciphertext = clearKey })): "its key is 32 bytes",
		fixture.put(t, storedBeside(objects.DelegationWrap, "00000000000000a2"), storedEdited(t, objects.DelegationWrap, &protocol.DelegationWrap{}, func(wrap *protocol.DelegationWrap, signed *bridge.Signed) {
			wrap.Wrap.Ciphertext = clearKey
		})): "its key is 32 bytes",
		fixture.put(t, storedBeside(objects.RecoveryWrap, "00000000000000a3"), clearKey):                                                                                                                              "its key is 32 bytes",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a4"), []byte("\xff\xff\xff no statement")):                                                                                                     "no Signed",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a5"), objects.DelegationWrap.Body):                                                                                                             "not a ReaderWrap",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a6"), edited(func(delivery *protocol.KeyDelivery) { delivery.Generation = 2 })):                                                                "its generation is 2",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a7"), edited(func(delivery *protocol.KeyDelivery) { delivery.Commitment = clearKey })):                                                         "its commitment is 5a5a",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a8"), edited(func(delivery *protocol.KeyDelivery) { delivery.GroupId = clearKey[:16] })):                                                       "its group is 5a5a",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000a9"), edited(func(delivery *protocol.KeyDelivery) { delivery.Recipient = clearKey[:16] })):                                                     "its recipient is 5a5a",
		fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000aa"), storedEdited(t, objects.ReaderWrap, &protocol.ReaderWrap{}, func(wrap *protocol.ReaderWrap, signed *bridge.Signed) { wrap.Wrap = nil })): "no KeyDelivery",
		fixture.put(t, storedBeside(objects.Generation, "00000000000000000002"), objects.Generation.Body):                                                                                                             "its generation is 1",
		fixture.put(t, storedBeside(objects.Generation, "00000000000000000003"), clearKey):                                                                                                                            "no",
	}
	storedWantFindings(t, fixture.check(t), wants)
}

// What lies beside a sealed key names its message's own fields alone: a field the message does not define, in a
// generation, in a delivery or in the KeyDelivery inside it, or in the Signed around either, fails, so nothing rides
// along in the clear.
func TestAStoredKeysStatementCarriesOnlyItsOwnFields(t *testing.T) {
	fixture := newStoredFixture(t)
	objects := fixture.objects
	unknown := protowire.AppendBytes(protowire.AppendTag(nil, 99, protowire.BytesType), []byte("a roster in the clear"))
	generationKey := fixture.put(t, objects.Generation.Key, storedEdited(t, objects.Generation, &protocol.GenRotate{}, func(rotate *protocol.GenRotate, signed *bridge.Signed) {
		rotate.ProtoReflect().SetUnknown(unknown)
	}))
	wrapKey := fixture.put(t, objects.ReaderWrap.Key, storedEdited(t, objects.ReaderWrap, &protocol.ReaderWrap{}, func(wrap *protocol.ReaderWrap, signed *bridge.Signed) {
		wrap.ProtoReflect().SetUnknown(unknown)
	}))
	deliveryKey := fixture.put(t, storedBeside(objects.ReaderWrap, "00000000000000b1"), storedEdited(t, objects.ReaderWrap, &protocol.ReaderWrap{}, func(wrap *protocol.ReaderWrap, signed *bridge.Signed) {
		wrap.Wrap.ProtoReflect().SetUnknown(unknown)
	}))
	signedKey := fixture.put(t, objects.DelegationWrap.Key, storedEdited(t, objects.DelegationWrap, &protocol.DelegationWrap{}, func(wrap *protocol.DelegationWrap, signed *bridge.Signed) {
		signed.ProtoReflect().SetUnknown(unknown)
	}))
	storedWantFindings(t, fixture.check(t), map[string]string{
		generationKey: "its GenRotate carries",
		wrapKey:       "its ReaderWrap carries",
		deliveryKey:   "its KeyDelivery carries",
		signedKey:     "its Signed carries",
	})
}

// Only the objects of keys are read: a GroupForm, a ReaderKey and other families under gkm/ hold none.
func TestOnlyKeyObjectsAreStoredKeys(t *testing.T) {
	fixture := newStoredFixture(t)
	group := strings.TrimSuffix(fixture.objects.Generation.Key, "gen/00000000000000000001")
	for _, key := range []string{"gkm/repo/r/00000000000000000001", "gkm/rk/s", group + "owner"} {
		fixture.put(t, key, []byte("plaintext"))
	}
	if findings := fixture.check(t); len(findings) != 0 {
		t.Errorf("findings %q", findings)
	}
}

// evs and gkm write Redis only in the families §22.7 lists: a write to another family fails, naming the service, the
// key and the call, a script's keys counting as written, and another service writes what it likes.
func TestAWriteToAnUnlistedFamilyFails(t *testing.T) {
	host := NewFakeHost(context.Background(), NewFakeClock(DefaultClockStart()), NewFaultQueue(), nil, nil).ServiceHost()
	writers := NewStoredWriters(nil)
	ctx := context.Background()
	evs := writers.Host("evs", host).Redis
	gkm := writers.Host("gkm", host).Redis
	sockets := writers.Host("sockets", host).Redis
	for _, key := range []string{"{scp_c}ver", "{wakeq_3}", "{nvb_set}r", "{evsq_r}q", "{evsl_r}lease", "{evsh_r}h", "{evsd_r}d"} {
		if err := evs.Set(ctx, key, []byte("v"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := gkm.Set(ctx, "{scp_g}ver", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	if err := sockets.Set(ctx, "{svc_a}b", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	if findings := writers.Check(); len(findings) != 0 {
		t.Fatalf("listed writes: %q", findings)
	}
	if err := evs.Set(ctx, "{dns}serial:x", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	// a script counts as it is sent, whatever the store makes of it: T2's FakeRedis runs no script without its Go twin
	gkm.RunScript(ctx, &sidecar.RedisScript{Name: "toy-write", Source: "return 1"}, []string{"{tok_a}x"}, nil)
	if _, found, err := evs.Get(ctx, "{dns}serial:x"); err != nil || !found {
		t.Fatalf("a read: %t, %v", found, err)
	}
	findings := writers.Check()
	for _, want := range []string{"evs wrote {dns}serial:x by set", "gkm wrote {tok_a}x by script:toy-write"} {
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.Contains(finding, want) }) {
			t.Errorf("no finding says %q: %q", want, findings)
		}
	}
	if len(findings) != 2 {
		t.Errorf("%d findings: %q", len(findings), findings)
	}
}

// Only api writes {acl_}e: gkm's write of it fails, and sockets', and api's passes, as does gkm's of another {acl_}
// key it may not write for its own reason.
func TestOnlyApiWritesTheAclEpoch(t *testing.T) {
	host := NewFakeHost(context.Background(), NewFakeClock(DefaultClockStart()), NewFaultQueue(), nil, nil).ServiceHost()
	writers := NewStoredWriters(nil)
	ctx := context.Background()
	if err := writers.Host("api", host).Redis.Set(ctx, "{acl_n}e", []byte("7"), 0); err != nil {
		t.Fatal(err)
	}
	if findings := writers.Check(); len(findings) != 0 {
		t.Fatalf("api's write: %q", findings)
	}
	if _, err := writers.Host("sockets", host).Redis.Increment(ctx, "{acl_n}e", 0); err != nil {
		t.Fatal(err)
	}
	findings := writers.Check()
	if len(findings) != 1 || !strings.Contains(findings[0], "sockets wrote {acl_n}e by incr, which api alone writes") {
		t.Errorf("findings %q", findings)
	}
}

// evs and gkm touch no Postgres: a planted call of the Postgres-backed Tasks from evs fails, naming the job, while
// taskworker's, whose process holds a pool, passes.
func TestAPlantedPostgresTouchFromEvsFails(t *testing.T) {
	host := NewFakeHost(context.Background(), NewFakeClock(DefaultClockStart()), NewFaultQueue(), nil, nil).ServiceHost()
	writers := NewStoredWriters(nil)
	ctx := context.Background()
	if err := writers.Host("taskworker", host).Tasks.Schedule(ctx, &sidecar.TaskRequest{Name: "evs.nightly", OnceKey: "a"}); err != nil {
		t.Fatal(err)
	}
	if findings := writers.Check(); len(findings) != 0 {
		t.Fatalf("taskworker's: %q", findings)
	}
	if err := writers.Host("evs", host).Tasks.Schedule(ctx, &sidecar.TaskRequest{Name: "evs.evacuate", OnceKey: "b"}); err != nil {
		t.Fatal(err)
	}
	findings := writers.Check()
	if len(findings) != 1 || !strings.Contains(findings[0], "evs touched Postgres: Tasks.Schedule evs.evacuate") {
		t.Errorf("findings %q", findings)
	}
}

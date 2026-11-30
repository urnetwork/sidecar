package searchsigner

// The signer's own Redis families (SRCH-M13-03; compute-10, I-18, QD-1461): every key it writes belongs to compute-10,
// which names {ssg}n:, {ssg}t: and {ssg}x: in its store, the schema guard's run-time half holding them there, since
// its static scan reads no tag without an underscore.

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

func TestSearchSignerKeyFamiliesHaveRows(t *testing.T) {
	guard, err := sidecartest.LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	list, err := sidecartest.LoadMetadataList()
	if err != nil {
		t.Fatal(err)
	}
	row := list.Row("compute-10")
	if row == nil || !row.Live() {
		t.Fatal("compute-10 is no live row")
	}
	world := newTestSearchSignerWorld(t, nil)
	nonce := testSearchSignerNonce("one")
	sealed, key := world.seal(testSearchSignerAddress("payee"), nonce, 10_000)
	world.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)
	if err := world.signer.tickets.keepTransaction(world.ctx, nonce, [searchSignerTransactionByteCount]byte{1}); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for key := range world.redis.Dump() {
		keys = append(keys, key)
		family := sidecartest.MetadataRedisFamily(key)
		found := false
		for _, rowFamily := range row.Families() {
			found = found || rowFamily == family
		}
		if !found {
			t.Errorf("%s's family %s is not in compute-10's store", key, family.Name)
		}
	}
	if len(keys) != 3 {
		t.Fatalf("the signer wrote %d keys, want its three families' one each: %v", len(keys), keys)
	}
	findings, err := guard.CheckStores(t.Context(), &sidecartest.SchemaGuardStores{RedisKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		t.Error(finding)
	}
	// a family no row names fails the same check
	findings, err = guard.CheckStores(t.Context(), &sidecartest.SchemaGuardStores{RedisKeys: []string{"{ssz}n:" + strings.Repeat("00", 32)}})
	if err != nil || len(findings) != 1 {
		t.Fatalf("a stray family: %v %v", findings, err)
	}
}

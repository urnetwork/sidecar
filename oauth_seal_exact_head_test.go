//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

const sealTestPath = "link.json"

func sealExactWriter(t *testing.T) (*evsTestWriter, *deviceSealFile) {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_SECRET
	writer.world.config.repo.OwnerMemberId = evsTestId("seal owner").Bytes()
	writer.server.know(sealTestPath, "unrelated")
	writer.server.format2 = true
	writer.world.headOnlyExact = true
	writer.test.client.EnableFormat2Reader()
	writer.test.client.SetFormat2Source(func() bool { return true })
	err := writeDeviceSealPaths(t.Context(), writer.test.client, writer.world.repoId,
		[]*deviceSealWrite{{Path: sealTestPath, Content: []byte("seed"), Versionless: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := readDeviceSealFile(t.Context(), writer.test.client, writer.world.repoId, sealTestPath, 1024)
	if err != nil || record == nil || record.head.version == 0 {
		t.Fatalf("read the verified record: %v", err)
	}
	if entry := writer.entry(t, sealTestPath); entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		t.Fatal("the fixture did not create a versionless secret")
	}
	return writer, record
}

func sealColdWriter(t *testing.T, writer *evsTestWriter) *EvsClient {
	t.Helper()
	cold := newEvsTestClient(t, writer.server, newEvsTestStore(t)).client
	cold.args.Gkm = writer.gkm
	cold.args.Config = writer.test.client.args.Config
	cold.args.Sign = writer.test.client.args.Sign
	cold.args.Identity = writer.test.client.args.Identity
	cold.EnableFormat2Reader()
	cold.SetFormat2Source(func() bool { return true })
	if cold.refEpochState(writer.world.repoId, writer.world.refId) != nil {
		t.Fatal("the new client already had ref state")
	}
	return cold
}

// A secret written while the device has not heard its network's gate again, as right after its own repo was created, waits
// for the answer and goes versionless. It went versioned, and each version of the secret was kept for good.
func TestASecretWaitsForTheGateBeforeItIsWrittenVersioned(t *testing.T) {
	for _, c := range []struct {
		name       string
		answeredAt int
		versioning protocol.EvsVersioning
	}{
		{name: "answered at once", answeredAt: 1, versioning: protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS},
		{name: "answered later", answeredAt: 4, versioning: protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS},
	} {
		writer, _ := sealExactWriter(t)
		client := writer.test.client
		const path = "later.json"
		writer.server.know(path)
		askedCount := 0
		client.stateLock.Lock()
		client.format2Source = func() (bool, bool) {
			askedCount += 1
			return c.answeredAt <= askedCount, c.answeredAt <= askedCount
		}
		client.stateLock.Unlock()
		if err := writeDeviceSealPaths(t.Context(), client, writer.world.repoId,
			[]*deviceSealWrite{{Path: path, Content: []byte("secret"), Versionless: true}}, nil); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if versioning := writer.entry(t, path).GetVersioning(); versioning != uint32(c.versioning) {
			t.Errorf("%s: the secret has versioning %d, want %d", c.name, versioning, c.versioning)
		}
	}
}

func TestDeviceSealExactWriteUsesFreshCapabilityOnColdClient(t *testing.T) {
	writer, before := sealExactWriter(t)
	client := sealColdWriter(t, writer)
	var reads []*protocol.EvsReadRequest
	writer.world.beforeRead = func(req *protocol.EvsReadRequest) { reads = append(reads, req) }
	err := writeDeviceSealPaths(t.Context(), client, writer.world.repoId,
		[]*deviceSealWrite{{Path: sealTestPath, Content: []byte("updated"), IfVersion: before.Version}}, &before.head)
	if err != nil {
		t.Fatal(err)
	}
	// This twin advertises the capability on fresh head-only reads only, never on path reads.
	// The fresh probe must not depend on which request the path planner spends Fresh on.
	if len(reads) < 2 || !reads[0].GetFresh() || len(reads[0].GetPaths()) != 0 ||
		!slices.ContainsFunc(reads[1:], func(req *protocol.EvsReadRequest) bool { return len(req.GetPaths()) != 0 }) {
		t.Fatalf("expected a fresh head-only capability request followed by path planning, got %v", reads)
	}
	posted := writer.server.postedStatements
	if len(posted) != 2 {
		t.Fatalf("got %d pushes including the seed, want two", len(posted))
	}
	verified, err := client.Verifier().Walk(t.Context(), writer.world.repoId, writer.world.refId,
		before.head.version, before.head.chain, before.head.version+1)
	if err != nil || len(verified) != 1 {
		t.Fatalf("verify the committed seal push: %v", err)
	}
	push := verified[0].Statement.Push
	exact := uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	if push.GetFlags()&exact == 0 || push.GetBaseVersion() != before.head.version || !bytes.Equal(push.GetBaseChain(), before.head.chain[:]) {
		t.Fatal("the actual device-seal writer did not sign the verified base")
	}
	if entry := writer.entry(t, sealTestPath); entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		t.Fatal("the exact update changed the versionless setting")
	}
}

func TestDeviceSealExactWriteRefusesStaleOrUnsupportedHead(t *testing.T) {
	for _, name := range []string{"moved before planning", "moved during planning", "server refusal", "unsupported", "indexable repo"} {
		func(t *testing.T) {
			writer, before := sealExactWriter(t)
			client := sealColdWriter(t, writer)
			want := errDeviceSealConflict
			posted := 1
			advance := func() {
				if _, err := writer.write(t, "unrelated", []byte("an independent commit")); err != nil {
					t.Fatal(err)
				}
				posted++
			}
			switch name {
			case "moved before planning":
				advance()
			case "moved during planning":
				writer.world.beforeRead = func(req *protocol.EvsReadRequest) {
					if len(req.GetPaths()) != 0 {
						writer.world.beforeRead = nil
						advance()
					}
				}
			case "server refusal":
				writer.server.pushRefusals = []*evsTestRefusal{{
					status: http.StatusConflict,
					reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE},
				}}
				posted++
			case "unsupported":
				writer.world.headOnlyExact = false
				want = errEvsSecretExactHeadUnsupported
			case "indexable repo":
				writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
				want = ErrEvsWriteInvalid
			}
			err := writeDeviceSealPaths(t.Context(), client, writer.world.repoId,
				[]*deviceSealWrite{{Path: sealTestPath, Content: []byte("wrong"), IfVersion: before.Version}}, &before.head)
			if !errors.Is(err, want) || len(writer.server.postedStatements) != posted {
				t.Fatalf("write error %v, pushes %d, want %v and %d", err, len(writer.server.postedStatements), want, posted)
			}
			after, err := readDeviceSealFile(t.Context(), writer.test.client, writer.world.repoId, sealTestPath, 1024)
			if err != nil || after == nil || !bytes.Equal(after.Content, before.Content) {
				t.Fatalf("the refused attempt changed the stored record: %v", err)
			}
		}(t)
	}
}

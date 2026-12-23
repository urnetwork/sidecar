//go:build !js && !ios_extension && !sidecar_http

// evs_read in the Harness reads a file only up to the most its result can hold, never the whole file (owner decision
// 815; §16.5's evs_read row; R-EVS-14, §11.15's evs working set row): MCP's 16 MiB ResourceByteCount capped at the
// Harness's 256 KiB ResultByteCount, past which a result is refused whole. A file past the cap, one of 12 MiB within
// MCP's limit and one of 48 MiB past it, read from evs's stand-in through a sealed store on disk, is refused by its
// sealed size before any of it is read: the call answers the result's "narrow the call", asks evs for none of the
// file's records and grows the heap by less than evsTestWorkingSetByteCount, where a read that reconstructed the file
// and copied it up to MCP's limit held up to that limit and read the whole file first. And the bound itself, ReadHead's
// EvsReadArgs.MaxByteCount: a file at it reads whole; one byte under the file's size refuses it with
// ErrEvsReadTooLarge, nothing written and none of its records asked for, with provenance asked or not; and the
// Harness's evs_read reads a file at its limit whole, answering the result's "narrow the call" where the cap is
// ResultByteCount and its own too-large text where MCP's ResourceByteCount is the lower. MCP's evs_read keeps 16 MiB
// (mcp/tools_evs.go), its own test holding the bound it asks for.
//
// evs is the stand-in (evs_world_test.go), answering only the objects a request names (evsNamedObjectsOnly,
// evs_lookup_test.go), so every byte of a file a read takes is one it asked for, which evsRangesAsked counts. The
// working-set test serves each reply from the bytes a warm-up read rendered (evsReadWorkingSetReplies). Not on js,
// whose sealed store has no files to spill to.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A reader of the world as world.reader makes one, on store, calling evs through transport, the ranges its reads ask
// for counted.
func evsRangesAskedReader(t *testing.T, world *evsTestWorld, transport http.RoundTripper, store SidecarStore) (*evsTestClient, *evsRangesAsked) {
	t.Helper()
	asked := &evsRangesAsked{transport: transport}
	test := newEvsTestClient(t, world, store)
	test.client.http.transport = wrapSidecarApiTransport(asked)
	test.client.args.Gkm = world.gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("reader"), ClientId: evsTestId("reader client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	return test, asked
}

// The DESIGN tools' test network over one repo a real client reads: its evs calls go to repo, a general repo's, and
// every other call is the test network's.
type harnessEvsRepoNetwork struct {
	*harnessTestNetwork
	repoId Id
	repo   *EvsRepo
}

func (self *harnessEvsRepoNetwork) EvsRepo(repoId Id) harnessEvsRepo {
	if repoId != self.repoId {
		return nil
	}
	return self.repo
}

// A world for the evs tools over repo, as newHarnessDesignTestWorld makes one over the test network's repos.
func newHarnessEvsRepoWorld(t *testing.T, repoId Id, repo *EvsRepo) (*harnessDesignTestWorld, *harnessEvsRepoNetwork) {
	t.Helper()
	network := &harnessEvsRepoNetwork{harnessTestNetwork: newHarnessTestNetwork(), repoId: repoId, repo: repo}
	network.repoKinds[repoId] = protocol.RepoKind_REPO_KIND_GENERAL
	world := newHarnessTestWorld(t, nil, harnessDesignTestSpecs(), &HarnessArgs{Network: network})
	events := make(chan *HarnessEvent, 64)
	run, err := NewHarnessRun(context.Background(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: world.runs,
		Emit: func(agentId Id, event *HarnessEvent) error {
			select {
			case events <- event:
			default:
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return &harnessDesignTestWorld{harnessTestWorld: world, network: network.harnessTestNetwork, run: run, events: events}, network
}

// ReadHead's bound (EvsReadArgs.MaxByteCount; owner decision 815): a file at the bound reads whole, and a bound one
// byte under its size refuses it with ErrEvsReadTooLarge, nothing written and none of its records asked for, with the
// push's provenance asked or not. The Harness's evs_read reads it whole under the default cap, ResultByteCount; refuses
// it with the result's "narrow the call" once ResultByteCount is one byte under its size; and, with MCP's
// ResourceByteCount the lower, reads it whole at that limit and refuses it with its own too-large text one byte under
// it, asking for none of it each time it refuses.
func TestEvsReadHeadRefusesAFilePastItsBoundUnread(t *testing.T) {
	world := newEvsTestWorld(t)
	const path = "bound.bin"
	content := evsReadWorkingSetContent("read bound", 1000)
	keys := evsTestKeys(t, world.repoId, 1)
	sealed, err := EvsSealMetadata(keys.manifest, &protocol.EvsSealedMetadata{Provenance: &protocol.EvsProvenance{}})
	if err != nil {
		t.Fatal(err)
	}
	world.nextMetadata = sealed
	world.push(&evsTestChange{path: path, content: content, segment: true})
	reader, asked := evsRangesAskedReader(t, world, &evsTestTransport{handler: &evsNamedObjectsOnly{t: t, handler: world}}, newEvsTestStore(t))
	// each read asks for its own bytes, so what one asked for tells what it took (evs_read_shared.go)
	reader.client.sharing = nil
	repo := reader.client.Repo(world.repoId)
	ctx := context.Background()
	whole := &bytes.Buffer{}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, MaxByteCount: int64(len(content))}, whole)
	if err != nil || info.Size != uint64(len(content)) || !bytes.Equal(whole.Bytes(), content) {
		t.Fatalf("a file at its bound: %+v, %v", info, err)
	}
	if asked.asked.Load() < int64(len(content)) {
		// the stand-in carries no record unasked, so a read that takes the file asks for all of it
		t.Fatalf("a whole read asked for %d bytes of a file of %d", asked.asked.Load(), len(content))
	}
	for _, provenance := range []bool{false, true} {
		before := asked.asked.Load()
		out := &bytes.Buffer{}
		_, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, MaxByteCount: int64(len(content)) - 1, Provenance: provenance}, out)
		if !errors.Is(err, ErrEvsReadTooLarge) || out.Len() != 0 {
			t.Errorf("provenance %t: a file past its bound: %v, %d bytes written", provenance, err, out.Len())
		}
		if took := asked.asked.Load() - before; took != 0 {
			t.Errorf("provenance %t: a file past its bound asked for %d bytes of it", provenance, took)
		}
	}
	tool, network := newHarnessEvsRepoWorld(t, world.repoId, repo)
	args := `{"repo":"` + world.repoId.String() + `","path":"` + path + `"}`
	resultByteCount := network.mcp.ResultByteCount
	for _, limits := range []struct {
		name       string
		result     int
		resource   int64
		refusal    error
		readsWhole bool
	}{
		{name: "under the default cap", result: resultByteCount, resource: network.mcp.ResourceByteCount, readsWhole: true},
		{name: "past the result's cap", result: len(content) - 1, resource: network.mcp.ResourceByteCount, refusal: errHarnessDesignTooLarge},
		{name: "at MCP's lower limit", result: resultByteCount, resource: int64(len(content)), readsWhole: true},
		{name: "past MCP's lower limit", result: resultByteCount, resource: int64(len(content)) - 1, refusal: errHarnessEvsTooLarge},
	} {
		network.mcp.ResultByteCount, network.mcp.ResourceByteCount = limits.result, limits.resource
		before := asked.asked.Load()
		result, err := tool.call(t, HarnessToolEvsRead, args)
		took := asked.asked.Load() - before
		if !limits.readsWhole {
			if !errors.Is(err, limits.refusal) || took != 0 {
				t.Errorf("evs_read %s: %v, %d bytes of the file asked for", limits.name, err, took)
			}
			continue
		}
		if err != nil {
			t.Fatalf("evs_read %s: %v", limits.name, err)
		}
		out := &harnessEvsReadOut{}
		harnessDesignTestEnvelope(t, result, out)
		if out.Size != uint64(len(content)) || out.Content == "" || took < int64(len(content)) {
			t.Fatalf("evs_read %s: %+v, %d bytes of the file asked for", limits.name, out, took)
		}
	}
}

// R-EVS-14 for evs_read in the Harness (owner decision 815): a file of 4 MiB chunk records past the Harness's 256 KiB
// cap, one within MCP's 16 MiB and one three times past it, is refused with the result's "narrow the call", asking evs
// for no byte of the file past the cap and growing the heap by less than evsTestWorkingSetByteCount: the tool holds
// none of a file it refuses.
func TestHarnessEvsReadWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newEvsTestWorld(t)
	files := []struct {
		path      string
		byteCount int
	}{
		{path: "within.bin", byteCount: 12*1024*1024 + 100*1000},
		{path: "far.bin", byteCount: 48*1024*1024 + 100*1000},
	}
	keys := evsTestKeys(t, world.repoId, 1)
	for _, file := range files {
		content := evsReadWorkingSetContent("evs_read past its cap: "+file.path, file.byteCount)
		fileId := NewEvsSlotId()
		chain := []*protocol.EvsLocator{}
		for _, chunk := range evsChunkBounds(int64(len(content))) {
			body := content[chunk.Offset : chunk.Offset+chunk.Length]
			chain = append(chain, world.segmentRecord(keys, fileId, evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHUNK, 1, body), body))
		}
		sealed, err := EvsSealMetadata(keys.manifest, &protocol.EvsSealedMetadata{Provenance: &protocol.EvsProvenance{}})
		if err != nil {
			t.Fatal(err)
		}
		world.nextMetadata = sealed
		world.pushEntry(file.path, func(pushId Id, baseVersion uint64, version uint64) []byte {
			return world.chainEntry(content, fileId, chain, pushId, baseVersion, version)
		})
	}
	replies := newEvsReadWorkingSetReplies(t, &evsNamedObjectsOnly{t: t, handler: world})
	// a warm-up reader new to the world reads each file whole, rendering every reply a read of it asks for, its
	// records' and its provenance's among them, so each measured call, by a reader as new, is served from kept bytes
	// whatever it asks
	for _, file := range files {
		warm, _ := evsRangesAskedReader(t, world, replies, newEvsTestStore(t))
		info, err := warm.client.Repo(world.repoId).ReadHead(context.Background(), &EvsReadArgs{Path: file.path, Provenance: true}, io.Discard)
		if err != nil || info.Size != uint64(file.byteCount) {
			t.Fatalf("warming up %s: %+v, %v", file.path, info, err)
		}
		warm.client.Close()
	}
	replies.render(false)
	for _, file := range files {
		reader, asked := evsRangesAskedReader(t, world, replies, evsReadWorkingSetDiskStore(t))
		tool, network := newHarnessEvsRepoWorld(t, world.repoId, reader.client.Repo(world.repoId))
		limit, _ := harnessEvsReadLimit(network.Mcp())
		if limit != int64(network.Mcp().ResultByteCount) || int64(file.byteCount) < 32*limit {
			t.Fatalf("%s: a file of %d bytes is not far past the Harness's cap of %d", file.path, file.byteCount, limit)
		}
		args := `{"repo":"` + world.repoId.String() + `","path":"` + file.path + `"}`
		var err error
		start := time.Now()
		growth := evsHeapGrowthWhile(t, func() {
			_, err = tool.call(t, HarnessToolEvsRead, args)
		})
		took := asked.asked.Load()
		t.Logf("evs_read of %d bytes past a cap of %d: %v; asked evs for %d bytes of the file, the heap grew %d bytes at most, in %v",
			file.byteCount, limit, err, took, growth, time.Since(start).Round(time.Millisecond))
		if !errors.Is(err, errHarnessDesignTooLarge) {
			t.Errorf("evs_read of %s past the cap: %v", file.path, err)
		}
		if limit < took {
			t.Errorf("evs_read of %s asked evs for %d bytes of the file, past the cap of %d", file.path, took, limit)
		}
		if evsTestWorkingSetByteCount <= growth {
			t.Errorf("evs_read of %s past the cap grew the heap %d bytes", file.path, growth)
		}
	}
	runtime.KeepAlive(world)
	runtime.KeepAlive(replies)
}

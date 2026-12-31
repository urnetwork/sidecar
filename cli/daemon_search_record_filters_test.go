package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const recordFilterQuery = "heliotrope"

type signedVaultSearchDocument struct {
	title, kind, agent, docType string
	runId                       string
	streamVersion               uint64
}

type signedVaultSearchFixture struct {
	world                 *testUrFollowWorld
	running               *sidecar.Sidecar
	evs                   *sidecar.EvsClient
	record                *sidecar.SidecarRecord
	vault, stream, writer sidecar.Id
	socket                string
	documents             []signedVaultSearchDocument
	// the vault's completed syncs since the fixture began counting them, as the record's WatchSyncs reports them
	vaultSyncs *sidecar.MonitorValue[int]
}

// The same authorized writes can drive a named scan and a separate format-2 companion probe.
func newSignedVaultSearchFixture(t *testing.T) *signedVaultSearchFixture {
	t.Helper()
	world, running, evs, record, vault, _ := hostedRecordNote(t)
	vaultSyncs := sidecar.NewMonitorValue(0)
	t.Cleanup(record.WatchSyncs(func(logId sidecar.Id) {
		if logId == vault {
			vaultSyncs.Update(func(count int) int { return count + 1 })
		}
	}))

	writer := running.Identity().SidecarId
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	type source struct {
		document signedVaultSearchDocument
		draft    *sidecar.RecordDraft
		ref      *sidecar.RecordEntryRef
	}
	noteTitle, askTitle := recordFilterQuery+" field notes", recordFilterQuery+" delivery question"
	sources := []source{
		{
			document: signedVaultSearchDocument{title: noteTitle, kind: "note", docType: "entry"},
			draft: &sidecar.RecordDraft{
				Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true,
				Body: &protocol.CoordinationBody{Text: noteTitle},
			},
		},
		{
			document: signedVaultSearchDocument{title: askTitle, kind: "ask", docType: "entry"},
			draft: &sidecar.RecordDraft{
				Kind: sidecar.RecordKindAsk, Source: sidecar.RecordSourceAgent, NoSession: true,
				Body: &protocol.CoordinationBody{Text: askTitle},
			},
		},
	}
	const harness = "claude"
	for _, agent := range []string{"planner", "reviewer"} {
		run := sidecar.NewId()
		if err := runs.Create(world.ctx, &sidecar.RunFile{RunId: run, Harness: harness}); err != nil {
			t.Fatal(err)
		}
		title := recordFilterQuery + " " + agent + " run"
		sources = append(sources, source{
			document: signedVaultSearchDocument{title: title, kind: "run", agent: agent, docType: "run", runId: hex.EncodeToString(run.Bytes())},
			draft: &sidecar.RecordDraft{
				Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &run,
				Body: &protocol.ContextBody{Stage: 1, Harness: harness, AgentLabel: agent, Title: title},
			},
		})
	}
	refs := make([]*sidecar.RecordEntryRef, 0, len(sources))
	for i := range sources {
		source := &sources[i]
		written, err := record.Writer().Append(source.draft)
		if err != nil || len(written) != 1 || written[0].Spooled || written[0].LogId != vault {
			t.Fatalf("write %s to the member's vault: %+v, %v", source.draft.Kind, written, err)
		}
		source.ref = written[0]
		refs = append(refs, source.ref)
	}
	if err := record.Land(world.ctx, refs); err != nil {
		t.Fatal(err)
	}
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	stream, err := evs.Repo(vault).RefIdOf(world.ctx, sidecar.RecordStreamRefName(writer))
	if err != nil {
		t.Fatal(err)
	}
	documents := make([]signedVaultSearchDocument, 0, len(sources))
	for _, source := range sources {
		entry, ok := record.Reader().Entry(vault, source.ref.EntryId)
		if !ok || entry.State != sidecar.RecordEntryLive || entry.Leaf != source.ref.Leaf || entry.BodyInvalid ||
			entry.Kind() != source.draft.Kind || len(entry.Copies) != 1 {
			t.Fatalf("the reader did not verify the signed %s entry: %+v", source.draft.Kind, entry)
		}
		body := source.draft.Body.ProtoReflect().New().Interface()
		header := entry.Header.Header
		copy := entry.Copies[0]
		if err := proto.Unmarshal(entry.Body, body); err != nil || !proto.Equal(body, source.draft.Body) ||
			copy.StreamSidecarId != writer || copy.Version == 0 || !bytes.Equal(header.GetWriterSidecarId(), writer.Bytes()) ||
			hex.EncodeToString(header.GetRunId()) != source.document.runId || header.GetTainted() {
			t.Fatalf("the signed %s entry did not retain its body, writer and run: %v", source.draft.Kind, err)
		}
		doc := source.document
		doc.streamVersion = copy.Version
		documents = append(documents, doc)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(running.Identity().NetworkId, running); err != nil {
			t.Fatal(err)
		}
		for _, method := range slices.Concat(sidecar.DaemonSearchMethods(nil), sidecar.DaemonSearchSyncMethods()) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return &signedVaultSearchFixture{
		world: world, running: running, evs: evs, record: record, vault: vault, stream: stream, writer: writer,
		socket: daemon.socketPath, documents: documents, vaultSyncs: vaultSyncs,
	}
}

// One ur search of the query under flags that no change to the vault's reader cut short. A search opens on the reader
// as its last sync left it, waiting out a sync that is reading, and outlasts a sync that changes nothing it reads
// (record_reader.go's search row; QD-1718). A sync that does change it, reading a push that lands meanwhile, ends the
// search, which ur search answers as an expired cursor, and one that leaves the log incomplete leaves the stream
// unscanned. A try either ends waits for the vault's next completed sync and searches again. Real time bounds only the
// failure, which reports the last try.
func (self *signedVaultSearchFixture) search(t *testing.T, flags ...string) (*sidecar.SearchToolResult, int, string) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(self.world.ctx, urTestTimeout)
	defer cancel()
	for {
		// armed before the try, so a sync that ends during the try needs no wait
		_, synced := self.vaultSyncs.Get()
		stdout, stderr, exit := self.run(flags...)
		result := self.decode(t, stdout, stderr, exit)
		if !self.interruptedBySync(result, exit, stderr) {
			if result == nil {
				t.Fatalf("the search failed: exit=%d, stderr=%q", exit, stderr)
			}
			return result, exit, stderr
		}
		select {
		case <-synced:
		case <-waitCtx.Done():
			_, whole := self.record.Reader().Streams(self.vault)
			t.Fatalf("the signed reader did not hold one revision through the search: %v after %d syncs, the vault read whole %v; the last try: exit=%d, stderr=%q, result=%+v",
				waitCtx.Err(), self.vaultSyncs.Value(), whole, exit, stderr, result)
		}
	}
}

// One ur search of the query under flags: what it printed and its exit code. It reads no t, so it runs on any
// goroutine.
func (self *signedVaultSearchFixture) run(flags ...string) ([]byte, string, int) {
	cli, stdout, stderr := newTestUrCli(self.socket)
	network := self.running.Identity().NetworkId
	args := append([]string{"search", recordFilterQuery, "--network=" + network.String(), "--format=json"}, flags...)
	exit := testUrRun(cli, args...)
	return stdout.Bytes(), stderr.String(), exit
}

// What a search printed, nil where it answered an error alone.
func (self *signedVaultSearchFixture) decode(t *testing.T, stdout []byte, stderr string, exit int) *sidecar.SearchToolResult {
	t.Helper()
	if exit == urSearchExitError && len(stdout) == 0 {
		return nil
	}
	reply := &sidecar.SearchToolResult{}
	if err := json.Unmarshal(stdout, reply); err != nil {
		t.Fatalf("decode the search result: %v (exit %d, stderr %q)", err, exit, stderr)
	}
	return reply
}

// Whether a change to the vault's reader cut a try short: the daemon answered an expired search, or the search found
// the log not read whole and searched no repo, the stream left out as unbuilt rather than scanned.
func (self *signedVaultSearchFixture) interruptedBySync(result *sidecar.SearchToolResult, exit int, stderr string) bool {
	if result == nil {
		return exit == urSearchExitError && strings.Contains(stderr, sidecar.ErrSearchCursorExpired.Error())
	}
	return result.Counts.Repos == 0 && slices.ContainsFunc(result.Coverage, func(row *sidecar.SearchToolCoverage) bool {
		return row.RepoId == self.vault.String() && row.RefId == self.stream.String() && row.State == sidecar.SearchExcludedUnbuilt
	})
}

// Whether result covers the vault's stream in state.
func (self *signedVaultSearchFixture) covers(result *sidecar.SearchToolResult, state string) bool {
	return slices.ContainsFunc(result.Coverage, func(row *sidecar.SearchToolCoverage) bool {
		return row.RepoId == self.vault.String() && row.RefId == self.stream.String() && row.State == state
	})
}

// Waits until a search under flags finds the stream's index, whose files the device pushes by itself at a run's first
// entry (record_index.go; §11.14's companion row). A search before that scans the stream as unbuilt and answers
// partial, one after it scans it as searched, so a test of several searches waits for the one that lasts. The round
// that the stream's own push started may read the vault before those files are there, and the next hint's round is
// Search.HintCoalesce later (QD-048), on a clock that only the test moves.
func (self *signedVaultSearchFixture) awaitIndex(t *testing.T, flags ...string) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(self.world.ctx, urTestTimeout)
	defer cancel()
	for {
		result, exit, stderr := self.search(t, flags...)
		if self.covers(result, "searched") {
			return
		}
		if err := self.record.FlushIndex(waitCtx); err != nil {
			t.Fatalf("push the stream's index files: %v", err)
		}
		self.world.net.Clock().Advance(sidecar.DefaultSidecarSettings().Search.HintCoalesce)
		select {
		case <-time.After(100 * time.Millisecond):
		case <-waitCtx.Done():
			t.Fatalf("no index of the vault's stream reached the search: %v; the last try: exit=%d, stderr=%q, result=%+v", waitCtx.Err(), exit, stderr, result)
		}
	}
}

// The named vault's signed-reader scan filters entries by kind and writer, and derived run cards by agent.
func TestUrSearchFiltersVerifiedVaultStream(t *testing.T) {
	fixture := newSignedVaultSearchFixture(t)
	other := fixture.world.networks[0].Owner().SidecarId
	if fixture.writer == other {
		t.Fatal("the signed writer and the genesis device must be distinct")
	}
	writerFlag := "--sidecar=" + fixture.writer.String()
	scopeFlags := []string{"--scope=repo", "--repo=" + fixture.vault.String(), "--ref=" + string(sidecar.RecordStreamRefName(fixture.writer))}
	fixture.awaitIndex(t, scopeFlags...)
	keys := make(map[string]string)
	for _, test := range []struct {
		name  string
		flags []string
		want  []int
	}{
		{name: "shared query", want: []int{0, 1, 2, 3}},
		{name: "kind", flags: []string{"--kind=note"}, want: []int{0}},
		{name: "kind alternatives", flags: []string{"--kind=ask,note"}, want: []int{0, 1}},
		{name: "agent", flags: []string{"--agent=planner"}, want: []int{2}},
		{name: "writer", flags: []string{writerFlag}, want: []int{0, 1, 2, 3}},
		{name: "other device", flags: []string{"--sidecar=" + other.String()}},
		{name: "intersection", flags: []string{"--kind=run", "--agent=reviewer", writerFlag}, want: []int{3}},
	} {
		result, exit, stderr := fixture.search(t, append(slices.Clone(scopeFlags), test.flags...)...)
		wantExit := urExitOk
		if len(test.want) == 0 {
			wantExit = urSearchExitNone
		}
		// the stream scanned, its one repo searched and none left out, so a filter that keeps no hit is told apart from a
		// scan that never ran
		if exit != wantExit || !result.Status.Complete || result.Status.Tainted || len(result.Hits) != len(test.want) ||
			result.Counts.Repos != 1 || result.Counts.Excluded != 0 || !fixture.covers(result, "searched") {
			t.Fatalf("%s: expected a completed scan of the stream with %d hits and exit %d: exit=%d, stderr=%q, result=%+v",
				test.name, len(test.want), wantExit, exit, stderr, result)
		}
		hits := make(map[string]*sidecar.SearchToolHit, len(result.Hits))
		for _, hit := range result.Hits {
			hits[hit.Fields["title"]] = hit
		}
		for _, i := range test.want {
			doc := fixture.documents[i]
			hit := hits[doc.title]
			if hit == nil || hit.Network != fixture.running.Identity().NetworkId.String() || hit.RepoId != fixture.vault.String() ||
				hit.Ref != fixture.stream.String() || hit.Doc.Type != doc.docType || hit.Doc.Key == "" ||
				hit.Kind != doc.kind || hit.Fields["writer"] != fixture.writer.String() || hit.Stub ||
				hit.Trust != string(sidecar.SearchTrustOwn) || hit.Source != "content" || hit.Match != "confirmed" {
				t.Fatalf("%s: unexpected signed %s hit for %q: %+v", test.name, doc.kind, doc.title, hit)
			}
			version := hit.Version
			if doc.docType == "run" {
				// The lower 32 bits of a run card's version name the newest signed source in its stream.
				version = uint64(uint32(version))
				if hit.Fields["agent"] != doc.agent || hit.Fields["run_id"] != sidecar.ToolIdTextOf(doc.runId) {
					t.Fatalf("%s: run card did not carry its signed context: %+v", test.name, hit)
				}
			}
			if version != doc.streamVersion {
				t.Fatalf("%s: hit version %d, want signed stream version %d for %q", test.name, version, doc.streamVersion, doc.title)
			}
			if key := keys[doc.title]; key != "" && key != hit.Doc.Key {
				t.Fatalf("%s: the hit for %q changed document identity", test.name, doc.title)
			}
			keys[doc.title] = hit.Doc.Key
		}
	}
}

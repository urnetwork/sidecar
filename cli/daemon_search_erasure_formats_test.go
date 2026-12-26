//go:build sidecar_e2e

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
	"google.golang.org/protobuf/proto"
)

// The same two logical entries are written and read in each EVS format. An
// ordinary person erasure takes one entry's key, expires the reader's open
// search and leaves the other signed entry searchable.
func TestDaemonSearchRechecksSignedVaultAcrossErasureFormats(t *testing.T) {
	runDaemonSignedVaultSearch(t, []uint32{sidecar.EvsRepoFormat1, sidecar.EvsRepoFormat2}, false)
}

// The erasure in EVS format 1, which the format-2 case is read against.
func TestDaemonSearchRechecksSignedVaultAcrossErasureInFormat1(t *testing.T) {
	runDaemonSignedVaultSearch(t, []uint32{sidecar.EvsRepoFormat1}, false)
}

// The erasure in EVS format 2, through its companion index cut.
func TestDaemonSearchRechecksSignedVaultAcrossErasureInFormat2(t *testing.T) {
	runDaemonSignedVaultSearch(t, []uint32{sidecar.EvsRepoFormat2}, false)
}

// Distinct terms against the same held vault must produce different local results
// without calling either origin. The queries must still stay local after a signed
// erasure ends the earlier cursor and removes only its target.
func TestDaemonHostedVaultQueriesStayLocalAcrossSignedErasure(t *testing.T) {
	runDaemonSignedVaultSearch(t, []uint32{sidecar.EvsRepoFormat2}, true)
}

func runDaemonSignedVaultSearch(t *testing.T, formats []uint32, checkPrivacy bool) {
	t.Helper()
	for _, format := range formats {
		// a test of its own, so its cleanups end this format's world: the process holds one Net's test hooks at a
		// time, and the next format builds a Net
		if !t.Run(fmt.Sprintf("format_%d", format), func(t *testing.T) {
			world, engines, devices := newDaemonSearchReaderWorldInFormat(t, 1, false, format)
			var traffic *daemonVaultSearchTraffic
			if checkPrivacy {
				traffic = observeDaemonVaultSearchTraffic(t, world, engines)
			}
			pair := devices[0]
			writer, reader := pair.writer, pair.reader
			writerId := writer.Identity().SidecarId
			member := world.networks[0].Owner().MemberId

			keys, err := urDaemonGkmClient(writer)
			if err != nil {
				t.Fatal(err)
			}
			vault, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
				Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &member,
			})
			if err != nil {
				t.Fatal(err)
			}
			pin := writer.ConfigFollower().Client().Pin()
			if _, err := reader.ConfigFollower().Client().WaitFor(world.ctx, pin.GetVersion()); err != nil {
				t.Fatal(err)
			}
			readerRepo := testDaemonGkmRepoReader(t, world, writer, reader, vault).Repo(vault)
			writerEvs, err := urDaemonEvsClient(writer)
			if err != nil {
				t.Fatal(err)
			}
			for {
				_, changed := world.net.Clock().WatchTimers()
				if admitted, known := writerEvs.Format2Gate(); known && admitted == (format == sidecar.EvsRepoFormat2) {
					break
				}
				select {
				case <-changed:
				case <-world.ctx.Done():
					t.Fatalf("waiting for format %d admission: %v", format, world.ctx.Err())
				}
			}

			record, err := writer.Record()
			if err != nil {
				t.Fatal(err)
			}
			if err := record.PrepareDirectWrites(world.ctx); err != nil {
				t.Fatal(err)
			}
			targetText, controlText := "Redshank survey by the marsh", "Redshank survey by the inlet"
			var targetTerm, controlTerm string
			if traffic != nil {
				targetTerm = traffic.capture.CanaryText("erased-only search term")
				controlTerm = traffic.capture.CanaryText("surviving search term")
				targetText += " " + targetTerm
				controlText += " " + controlTerm
			}
			file := func(text string) *sidecar.RecordEntryRef {
				t.Helper()
				refs, err := record.Writer().Append(&sidecar.RecordDraft{
					Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true,
					Body: &protocol.CoordinationBody{Text: text},
				})
				if err != nil || len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vault ||
					refs[0].EntryId == (sidecar.Id{}) {
					t.Fatalf("filing the synthetic note: %+v, %v", refs, err)
				}
				if err := record.Land(world.ctx, refs); err != nil {
					t.Fatal(err)
				}
				return refs[0]
			}
			target := file(targetText)
			world.net.Clock().Advance(5 * time.Second)
			control := file(controlText)
			if control.EntryId == target.EntryId {
				t.Fatal("distinct notes have the same entry ID")
			}
			listing, err := readerRepo.ListRefs(world.ctx, nil)
			if err != nil || listing == nil || (listing.Format != sidecar.EvsRepoFormat1 && listing.Format != format) {
				t.Fatalf("unexpected storage format before erasure in format-%d fixture: %+v, %v", format, listing, err)
			}

			replica, err := reader.Record()
			if err != nil {
				t.Fatal(err)
			}
			read := replica.Reader()
			if err := read.Sync(world.ctx, vault); err != nil {
				t.Fatal(err)
			}
			writerRefName := sidecar.RecordStreamRefName(writerId)
			writerRef, err := readerRepo.RefIdOf(world.ctx, writerRefName)
			if err != nil || writerRef == (sidecar.Id{}) {
				t.Fatalf("the verified reader's writer stream: %v", err)
			}
			checkLive := func(ref *sidecar.RecordEntryRef, text string) *sidecar.RecordEntryCopy {
				t.Helper()
				entry, ok := read.Entry(vault, ref.EntryId)
				body := &protocol.CoordinationBody{}
				if !ok || entry == nil || entry.Header == nil || entry.Kind() != sidecar.RecordKindNote ||
					entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || entry.Header.Header.GetTainted() ||
					!bytes.Equal(entry.Header.Header.GetWriterSidecarId(), writerId.Bytes()) ||
					proto.Unmarshal(entry.Body, body) != nil || body.GetText() != text ||
					entry.Leaf != ref.Leaf || len(entry.Copies) != 1 || entry.Copies[0] == nil {
					t.Fatal("the independent reader did not verify the signed note and body")
				}
				copy := entry.Copies[0]
				if copy.StreamSidecarId != writerId || copy.Path == "" || copy.Version == 0 || copy.SlotId == (sidecar.Id{}) {
					t.Fatal("the verified copy did not bind the writer's stream, version and body slot")
				}
				return copy
			}
			targetCopy, controlCopy := checkLive(target, targetText), checkLive(control, controlText)
			if targetCopy.Path == controlCopy.Path ||
				(targetCopy.SlotId == controlCopy.SlotId && targetCopy.KeyIndex == controlCopy.KeyIndex) {
				t.Fatal("the two notes did not have independently held body keys")
			}

			client := dialDaemonSearchReaders(t, world, devices, traffic.markSearch(reader, readerRepo))
			defer client.Close()
			network := pair.networkId.String()
			call := func(args sidecar.SearchToolArgs) (*sidecar.SearchToolResult, error) {
				result := &sidecar.SearchToolResult{}
				err := client.Call(world.ctx, sidecar.DaemonMethodSearch,
					&urSearchParams{Network: network, SearchToolArgs: args}, false, result)
				return result, err
			}
			wait := 0
			request := sidecar.SearchToolArgs{
				Query: "redshank", Scope: "repo", Repos: []string{vault.String()}, Ref: string(writerRefName), Verify: "local", WaitMs: &wait,
			}
			documents := map[string]*sidecar.RecordEntryCopy{targetText: targetCopy, controlText: controlCopy}
			checkHit := func(hit *sidecar.SearchToolHit) string {
				t.Helper()
				if hit == nil {
					t.Fatal("the reader returned an empty hit")
				}
				text := hit.Fields["title"]
				copy := documents[text]
				if copy == nil || hit.Network != network || hit.RepoId != vault.String() || hit.Ref != writerRef.String() ||
					hit.Version != copy.Version || hit.Time != time.UnixMilli(copy.TimeMillis).UTC().Format(time.RFC3339) ||
					hit.Doc.Type != "entry" || len(hit.Doc.Key) != 32 || hit.Kind != "note" ||
					hit.Fields["writer"] != writerId.String() || hit.Match != "confirmed" || hit.Trust != "own" || hit.Stub ||
					(hit.Source != "content" && hit.Source != "index") || hit.Open == nil || hit.Open.Tool != "record_query" ||
					hit.HitId == "" || hit.Open.Arguments["hit"] != hit.HitId {
					t.Fatalf("the search did not name one of the signed note copies: %+v", hit)
				}
				return text
			}
			full, err := call(request)
			if err != nil || !full.Status.Complete || len(full.Hits) != 2 {
				t.Fatalf("the verified writer ref did not return both matching notes: %+v, %v", full, err)
			}
			if traffic != nil {
				traffic.requireCalibration(t)
			}
			docKeys := map[string]string{}
			for _, hit := range full.Hits {
				docKeys[checkHit(hit)] = hit.Doc.Key
			}
			if len(docKeys) != 2 || docKeys[targetText] == docKeys[controlText] {
				t.Fatal("the search did not return two distinct signed documents")
			}
			checkQueryPrivacy := func(erased bool) {
				t.Helper()
				if traffic == nil {
					return
				}
				now := world.net.Clock().Now()
				for _, test := range []struct {
					query, title string
					want         bool
				}{
					{query: targetTerm, title: targetText, want: !erased},
					{query: controlTerm, title: controlText, want: true},
				} {
					query := request
					query.Query = test.query
					marked, evs, gkm := traffic.marked.Load(), traffic.evs.Load(), traffic.gkm.Load()
					page, err := call(query)
					if after := traffic.marked.Load(); after != marked+1 {
						t.Fatalf("a held vault query entered the registered handler %d times with the foreground marker, want 1", after-marked)
					}
					if afterEvs, afterGkm := traffic.evs.Load(), traffic.gkm.Load(); evs != afterEvs || gkm != afterGkm {
						t.Fatalf("a held vault query caused %d EVS and %d GKM requests", afterEvs-evs, afterGkm-gkm)
					}
					want := 0
					if test.want {
						want = 1
					}
					if err != nil || !page.Status.Complete || len(page.Hits) != want {
						t.Fatalf("the held lookup returned %d hits, want %d: %v", len(page.Hits), want, err)
					}
					if test.want && (checkHit(page.Hits[0]) != test.title || page.Hits[0].Doc.Key != docKeys[test.title]) {
						t.Fatal("the held lookup did not return its original signed note")
					}
				}
				if !world.net.Clock().Now().Equal(now) {
					t.Fatal("the fixture clock changed during the query comparison")
				}
			}
			checkQueryPrivacy(false)
			one := request
			one.Limit = 1
			firstPage := func() *sidecar.SearchToolResult {
				t.Helper()
				page, err := call(one)
				if err != nil || page.Status.Complete || page.Status.NextCursor == "" || len(page.Hits) != 1 {
					t.Fatalf("first page before the erasure: %+v, %v", page, err)
				}
				checkHit(page.Hits[0])
				return page
			}
			before := firstPage()
			rest, err := call(sidecar.SearchToolArgs{Cursor: before.Status.NextCursor})
			if err != nil || !rest.Status.Complete || len(rest.Hits) != 1 ||
				checkHit(rest.Hits[0]) == checkHit(before.Hits[0]) {
				t.Fatalf("continuing the untouched search: %+v, %v", rest, err)
			}
			open := firstPage()
			now := world.net.Clock().Now()

			result, err := record.Eraser().Erase(world.ctx, &sidecar.RecordEraseArgs{
				LogId: vault, EntryIds: []sidecar.Id{target.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
			})
			if err != nil || result == nil || result.LogId != vault || result.ErasureId == (sidecar.Id{}) ||
				!slices.Equal(result.Erased, []sidecar.Id{target.EntryId}) || len(result.Missing) != 0 {
				t.Fatalf("the writer did not erase the requested fixture note: %+v, %v", result, err)
			}
			if format == sidecar.EvsRepoFormat2 {
				if result.Index == nil || !result.Index.Fenced || !result.Index.Completed || result.Index.Unproven ||
					result.Index.DocumentCount != 1 {
					t.Fatalf("format 2 did not complete the target document's index cut: %+v", result.Index)
				}
			} else if result.Index != nil {
				t.Fatalf("format 1 unexpectedly used a companion index cut: %+v", result.Index)
			}
			// Ordinary kept stream writes can leave the repo at format 1.
			// The format-2 CUT itself must raise it before the reader resumes.
			listing, err = readerRepo.ListRefs(world.ctx, nil)
			if err != nil || listing == nil || listing.Format != format {
				t.Fatalf("storage after erasure did not use EVS format %d: %+v, %v", format, listing, err)
			}
			erasures, err := readerRepo.ReadErasures(world.ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			var destroyedTarget, completed bool
			for _, entry := range erasures {
				if entry == nil || entry.ErasureId != result.ErasureId {
					continue
				}
				if entry.EraserSidecarId != writerId || entry.Version == 0 || entry.PushId == (sidecar.Id{}) {
					t.Fatal("the reader found an erasure from an unexpected signer or commit")
				}
				completed = completed || entry.Complete
				if entry.Completion {
					continue
				}
				for _, key := range entry.Keys {
					if key == nil {
						continue
					}
					if key.SlotId == controlCopy.SlotId && uint32(key.KeyIndex) == controlCopy.KeyIndex {
						t.Fatal("the native ERASE named the unaffected control note")
					}
					destroyedTarget = destroyedTarget || key.SlotId == targetCopy.SlotId && uint32(key.KeyIndex) == targetCopy.KeyIndex
				}
			}
			if !completed || !destroyedTarget {
				t.Fatal("the signed erasure history does not prove target-key destruction and completion")
			}
			if err := read.Sync(world.ctx, vault); err != nil {
				t.Fatal(err)
			}
			entry, ok := read.Entry(vault, target.EntryId)
			if !ok || entry == nil || entry.State != sidecar.RecordEntryErased || entry.Leaf != target.Leaf || len(entry.Body) != 0 {
				t.Fatal("the reader lacked the erased entry's authenticated header or kept its body")
			}
			checkLive(control, controlText)
			if !world.net.Clock().Now().Equal(now) {
				t.Fatal("the fake clock moved while the open cursor was held")
			}
			stale, err := call(sidecar.SearchToolArgs{Cursor: open.Status.NextCursor})
			var rpcErr *sidecar.DaemonRpcError
			if !errors.As(err, &rpcErr) || rpcErr.Code != sidecar.DaemonRpcFailed ||
				rpcErr.Message != sidecar.ErrSearchCursorExpired.Error() || len(stale.Hits) != 0 {
				t.Fatalf("continuing the cursor after the reader applied the erasure: %+v, %v", stale, err)
			}
			fresh, err := call(request)
			if err != nil || !fresh.Status.Complete || len(fresh.Hits) != 1 || checkHit(fresh.Hits[0]) != controlText ||
				fresh.Hits[0].Doc.Key != docKeys[controlText] {
				t.Fatalf("a new search did not retain exactly the unaffected note: %+v, %v", fresh, err)
			}
			checkQueryPrivacy(true)
			if traffic != nil {
				for _, finding := range traffic.capture.Scan() {
					t.Errorf("the service observer found %s in %s as %s", finding.Needle, finding.Source, finding.Form)
				}
				t.Log("both distinct vault searches completed with zero foreground EVS and GKM requests before and after signed erasure")
			}
			t.Logf("format %d verified the target ERASE, expired the old cursor and kept the control document", format)
		}) {
			t.Fatalf("format %d failed", format)
		}
	}
}

// Marks foreground calls only. The real Record ingester also reads EVS while
// these calls run, so counting wall-clock arrivals cannot attribute a request
// to a search. Capture also searches all handler bytes for both query canaries,
// independently of the marker.
type daemonVaultSearchTraffic struct {
	marked  atomic.Uint64
	evs     atomic.Uint64
	gkm     atomic.Uint64
	capture *sidecartest.PrivacyCapture
}

type daemonVaultSearchContextKey struct{}

func (self *daemonVaultSearchTraffic) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, daemonVaultSearchContextKey{}, self)
}

// Calibrate on the first real daemon search RPC. The one-shot probe shares
// the same marked context given to the stock handler for every search.
func (self *daemonVaultSearchTraffic) markSearch(reader *sidecar.Sidecar, repo *sidecar.EvsRepo) func(*sidecar.DaemonMethod) {
	return func(method *sidecar.DaemonMethod) {
		if self == nil || method.Name != sidecar.DaemonMethodSearch {
			return
		}
		handler := method.Handler
		var calibrated atomic.Bool
		search := func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if ctx.Value(daemonVaultSearchContextKey{}) == self {
				self.marked.Add(1)
			}
			if calibrated.CompareAndSwap(false, true) {
				if call.Sidecar != reader {
					return nil, errors.New("the calibration did not run on the enrolled search reader")
				}
				if err := calibrateDaemonVaultSearchOrigins(ctx, call.Sidecar, repo); err != nil {
					return nil, err
				}
			}
			return handler(ctx, call)
		}
		method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return search(self.context(ctx), call)
		}
	}
}

// Ordinary enrolled reads as the selected reader. Use the incoming context
// unchanged so these controls cannot pass if the actual daemon wrapper drops it.
func calibrateDaemonVaultSearchOrigins(ctx context.Context, reader *sidecar.Sidecar, repo *sidecar.EvsRepo) error {
	if _, err := repo.ListRefs(ctx, nil); err != nil {
		return fmt.Errorf("the daemon search EVS calibration: %w", err)
	}
	args, err := reader.GkmApiArgs()
	if err != nil {
		return err
	}
	gkm, err := sidecar.NewGkmApi(args)
	if err != nil {
		return err
	}
	configRepo, err := sidecar.IdFromBytes(reader.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	gkm.SetRepoScopes([]sidecar.GkmRepoScope{{RepoId: configRepo, Role: sidecar.GkmScopeRoleRead}})
	key, err := gkm.ReaderKey(ctx, reader.Identity().SidecarId)
	if err != nil {
		return fmt.Errorf("the daemon search GKM calibration: %w", err)
	}
	if key == nil {
		return errors.New("the daemon search GKM calibration did not return the enrolled reader's key")
	}
	return nil
}

func (self *daemonVaultSearchTraffic) requireCalibration(t *testing.T) {
	t.Helper()
	marked, evs, gkm := self.marked.Load(), self.evs.Load(), self.gkm.Load()
	if marked != 1 || evs == 0 || gkm == 0 {
		t.Fatalf("registered daemon search calibration missed tagged reads: calls=%d EVS=%d GKM=%d", marked, evs, gkm)
	}
	t.Logf("registered daemon search calibrated %d marked call with %d EVS and %d GKM arrivals", marked, evs, gkm)
}

func observeDaemonVaultSearchTraffic(t *testing.T, world *testUrFollowWorld, engines *enginenet.Engines) *daemonVaultSearchTraffic {
	t.Helper()
	traffic := &daemonVaultSearchTraffic{capture: sidecartest.NewPrivacyCapture()}
	for _, origin := range []struct {
		name     string
		arrivals *atomic.Uint64
	}{
		{name: "evs", arrivals: &traffic.evs},
		{name: "gkm", arrivals: &traffic.gkm},
	} {
		engine, ok := world.net.Process(origin.name).(sidecar.HttpEngine)
		if !ok {
			t.Fatalf("the private fixture has no %s handler", origin.name)
		}
		handler := traffic.capture.WrapHandler(origin.name, engine.Handler())
		engines.Api().ServeService(origin.name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Context().Value(daemonVaultSearchContextKey{}) == traffic {
				origin.arrivals.Add(1)
			}
			handler.ServeHTTP(w, r)
		}))
	}
	return traffic
}

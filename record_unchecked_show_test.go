//go:build !js && !ios_extension && !sidecar_http

// Who reads the entries whose writer's right was not judged (record_unchecked.go): what shows, sizes or erases the
// vault finds them in their places, and what goes on from an entry finds none.

package sidecar

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func TestRecordReadersThatShowTheLogFindTheEntriesApart(t *testing.T) {
	storage, log := testSessionHoldStorage()
	record := storage.record
	reader, session := record.reader, record.SessionReader()
	run, clean := Id{1}, Id{2}
	add := func(id byte, runId Id, right RecordEntryRight) *RecordReadEntry {
		body, err := proto.Marshal(&protocol.SessionEntryBody{NodeId: Id{id}.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		entry := &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: RecordEntryLive, Body: body, SignedBytes: []byte("signed"), Right: right,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(RecordKindSessionEntry), RunId: runId.Bytes(), WriterSidecarId: record.writer.sidecarId.Bytes(),
				Seq: uint64(id), Source: uint32(RecordSourceObserved),
			}},
		}
		log.addWithLock(entry)
		return entry
	}
	add(1, clean, RecordEntryRightJudged)
	add(2, run, RecordEntryRightVouched)
	unchecked := add(3, run, RecordEntryRightUnchecked)
	add(4, run, RecordEntryRightJudged)
	ids := func(entries []*RecordReadEntry) []Id {
		entryIds := []Id{}
		for _, entry := range entries {
			entryIds = append(entryIds, entry.EntryId)
		}
		return entryIds
	}
	judged, all := []Id{{1}, {4}}, []Id{{1}, {2}, {3}, {4}}

	if entries := ids(reader.Entries(log.logId)); !slices.Equal(entries, judged) {
		t.Errorf("Entries holds %v", entries)
	}
	if entries, _ := reader.EntriesOfKinds(log.logId, 0, RecordKindSessionEntry); !slices.Equal(ids(entries), judged) {
		t.Errorf("EntriesOfKinds holds %v", ids(entries))
	}
	if entries, total, err := reader.EntriesPage(t.Context(), log.logId, 0, 9); err != nil || total != 2 || !slices.Equal(ids(entries), judged) {
		t.Errorf("a page of entries holds %v of %d, %v", ids(entries), total, err)
	}
	if _, ok := reader.Entry(log.logId, Id{3}); ok {
		t.Error("Entry answers an unchecked entry")
	}
	if entry, ok := reader.shownEntry(log.logId, Id{3}); !ok || entry.Right != RecordEntryRightUnchecked {
		t.Error("an erasure does not find the unchecked entry")
	}
	rows, total, err := reader.displayPage(t.Context(), log.logId, 1, 2)
	if err != nil || total != 4 || len(rows) != 2 || rows[0].Right != RecordEntryRightVouched || rows[1].Right != RecordEntryRightUnchecked {
		t.Errorf("the display page is %v of %d, %v", rows, total, err)
	}

	if view, err := session.view(log.logId, clean, 0); err != nil || len(view.Nodes) != 1 {
		t.Errorf("a run judged whole: %v, %v", view, err)
	}
	if view, err := session.view(log.logId, run, 0); view != nil || !errors.Is(err, ErrSessionRunUnchecked) {
		t.Errorf("a run with entries apart goes on: %v, %v", view, err)
	}
	// what goes on from an entry before it finds the run without it, and never takes it for one that was erased
	if view, err := session.checkedView(log.logId, run, 0); err != nil || len(view.Nodes) != 2 || view.Nodes[0].EntryId != (Id{2}) || view.Nodes[1].EntryId != (Id{4}) {
		t.Errorf("the run as far as it was checked: %+v, %v", view, err)
	} else if _, ok := view.Node(Id{3}); ok || !view.leftOut || sessionRebuildMissing(view, Id{3}).State == RecordEntryErased {
		t.Errorf("it holds the unchecked entry, or says nothing of it: %+v", view)
	}
	if view, err := session.checkedView(log.logId, clean, 0); err != nil || len(view.Nodes) != 1 || view.leftOut {
		t.Errorf("a run judged whole leaves something out: %+v, %v", view, err)
	}
	view, err := session.viewWithParts(log.logId, run, 0, nil, true)
	if err != nil || len(view.Nodes) != 3 {
		t.Fatalf("the run is shown as %v, %v", view, err)
	}
	for i, untrusted := range []bool{false, true, false} {
		if view.Nodes[i].Untrusted != untrusted {
			t.Errorf("node %d, %s, is untrusted: %t", i, view.Nodes[i].Right, view.Nodes[i].Untrusted)
		}
	}
	sizes := &SessionSizes{LogId: log.logId}
	runs, err := sessionSizeSnapshot(reader, sizes, nil)
	if err != nil || runs[run].NodeCount != 3 || runs[run].UncheckedCount != 1 || runs[clean].UncheckedCount != 0 {
		t.Errorf("the runs' sizes are %v, %v", runs[run], err)
	}
	index := func() []Id {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return ids(log.sessionRunWithLock(run).writerNodes[record.writer.sidecarId])
	}
	if nodes := index(); !slices.Equal(nodes, []Id{{2}, {3}, {4}}) {
		t.Errorf("the run's page is over %v", nodes)
	}

	// judged by now, it joins the entries at their end and stays in its place for a person
	unchecked.Right = RecordEntryRightJudged
	log.ordered = append(log.ordered, unchecked)
	add(5, run, RecordEntryRightJudged)
	if entries := ids(log.shownWithLock()); !slices.Equal(entries, append(slices.Clone(all), Id{5})) {
		t.Errorf("shown in the order %v", entries)
	}
	if entries := ids(reader.Entries(log.logId)); !slices.Equal(entries, append(slices.Clone(judged), Id{3}, Id{5})) {
		t.Errorf("Entries holds %v", entries)
	}
	if nodes := index(); !slices.Equal(nodes, []Id{{2}, {3}, {4}, {5}}) {
		t.Errorf("the run's page is over %v", nodes)
	}
}

// Every function that reads the entries apart, and why it may. A function that is not here reads judged entries alone:
// one that starts, allows or answers something by an entry is never added.
var recordApartReaders = map[string]string{
	"record_unchecked.go addWithLock":                   "takes them in",
	"record_unchecked.go settleApart":                   "judges them",
	"record_unchecked.go UnshownCounts":                 "counts them",
	"record_unchecked.go EntriesApart":                  "answers them, named",
	"record_unchecked.go shownWithLock":                 "answers them, named",
	"record_unchecked.go shownEntry":                    "erases",
	"record_unchecked.go shownEntriesOfKinds":           "erases",
	"record_judged_word.go headBeforeWithLock":          "says less where one is compromised",
	"record_merge.go takeMergeSnapshot":                 "refuses the merge",
	"record_reader.go applyCoverageEntry":               "marks a body withheld or dropped",
	"record_reader.go checkBodies":                      "marks a body lost",
	"record_reader.go fetchBodiesWithLock":              "fetches a body to show",
	"record_reader.go readErasures":                     "erases",
	"record_reader.go markExpiredWithLock":              "erases",
	"record_reader.go setArchived":                      "archives",
	"record_reader.go noteErased":                       "erases",
	"record_reader.go applyErasureEntry":                "erases",
	"record_reader.go Erased":                           "erases",
	"record_pages.go displayPage":                       "shows",
	"record_erase.go Erase":                             "erases",
	"record_erase.go documentReads":                     "erases",
	"record_erase.go documentsOf":                       "erases",
	"record_erase.go plan":                              "erases",
	"record_erase.go rereadMetadata":                    "erases",
	"record_erase.go Plan":                              "erases",
	"record_erase_run.go RunEntries":                    "erases",
	"record_erase_run.go WithSessionBlobs":              "erases",
	"record_erase_run.go SessionImpact":                 "erases",
	"support_erase.go supportEraseEntriesOf":            "erases",
	"record_hidden.go HiddenCounts":                     "shows who hides what",
	"record_hidden_answer.go applyShownAgainEntry":      "shows what a person's answer names, whose own right was judged",
	"record_hidden_answer.go hiddenSessionBlobs":        "names a hidden message's parts, to be shown or erased with it",
	"record_show_again.go hiddenDevices":                "shows who hides what",
	"record_retention.go due":                           "expires",
	"record_retention.go retentionBasePaths":            "removes what is erased",
	"session_cap.go sessionReadVault":                   "expires",
	"session_cap.go sessionVaultTotals":                 "sizes",
	"session_storage.go sessionSizeSnapshot":            "sizes",
	"session_storage.go sessionHoldInputs":              "holds back an expiry",
	"session_storage.go tree":                           "shows",
	"session_page.go sessionRunWithLock":                "shows",
	"session_reader.go sessionViewEntries":              "shows, and Open refuses the run, OpenChecked leaves them out",
	"session_continue.go plan":                          "refuses to start from one",
	"session_search.go sessionSearchCandidates":         "shows",
	"session_search.go readRun":                         "shows",
	"search_member_scan.go recordIndexRows":             "shows",
	"search_member_scan.go wholeLog":                    "how many the search shows",
	"search_member_scan.go recordScan":                  "how many the search shows",
	"search_member_scan.go entryAt":                     "shows",
	"search_member_record.go past":                      "shows",
	"search_member_record.go holdWithLock":              "shows",
	"search_member_scan.go collectCardsWithLock":        "shows",
	"search_member_scan.go card":                        "shows",
	"record_export.go Export":                           "counts what it leaves out",
	"safety_history.go safetyHistoryUncheckedCount":     "counts what it leaves out",
	"program_schedule.go programScheduleVersionsOnce":   "waits for their bodies",
	"program_schedule.go programUncheckedApprovals":     "stops the schedule",
	"program_schedule_line.go programScheduleApprovals": "orders a schedule's versions; a run asks for its own approval",
	"program_store.go programHistoryIn":                 "stops the program",
	"program_share.go programShareVersions":             "stops the share",
	"program_community.go CommunityShares":              "stops the share",
	"record_approval_log.go answers":                    "closes the request",
	"record_approval_log.go answersIn":                  "closes the request; a spend counts judged entries alone (approvals)",
	"record_erase_session.go sessionPruneRuns":          "erases",
	"record_approval_notice.go approvalNoticeRequests":  "closes the request",
	"record_retention.go recordRetentionResidentRows":   "holds back an expiry",
	"session_enclave_authority.go enclaveEntriesWhole":  "shows why an enclave stopped, and refuses the loss",
	"thread_store.go readForReport":                     "refuses the report",
}

// Functions that have an `apart` of their own, which is no record's: each by the one expression that is skipped in it.
var recordOtherAparts = map[string]string{
	"evs_reseed.go Reseed":                          "run.apart",
	"evs_reseed_dropped.go askStored":               "self.apart",
	"evs_reseed_dropped.go holdToStored":            "self.apart",
	"evs_reseed_dropped.go readWithheld":            "self.apart",
	"harness_attached_dispatch.go checkTask":        "session.apart",
	"harness_attached_new_session.go admission":     "self.apart",
	"harness_busy.go Offer":                         "folder.apart",
	"harness_busy.go beside":                        "folder.apart",
	"harness_tool_grep_gnu.go grep":                 "self.apart",
	"harness_tool_grep_gnu.go harnessGnuGrepResult": "output.apart",
	"harness_tool_rg.go result":                     "self.apart",
	"harness_tool_rg.go searchInput":                "self.apart",
	"storage_back_compare.go readers":               "self.apart",
	"storage_back_compare.go setSource":             "self.apart",
	"storage_join_keep.go storageApart":             "component.merge.apart",
	"storage_upgrade_second.go tellApart":           "component.merge.apart",
}

func TestRecordEntriesApartHaveNoOtherReader(t *testing.T) {
	names := map[string]bool{"apart": true, "withApart": true, "shownWithLock": true, "shownEntry": true, "shownEntriesOfKinds": true, "openShown": true, "EntriesApart": true}
	packages, err := parser.ParseDir(token.NewFileSet(), ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for fileName, file := range packages["sidecar"].Files {
		if strings.HasSuffix(fileName, "_test.go") {
			continue
		}
		// jj's commands have an `apart` of their own, a set of commits
		isJj := strings.HasPrefix(fileName, "jj_")
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok && names[selector.Sel.Name] && !(isJj && selector.Sel.Name == "apart") &&
					recordOtherAparts[fileName+" "+function.Name.Name] != types.ExprString(selector) {
					found[fileName+" "+function.Name.Name] = true
				}
				return true
			})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(found)) {
		if recordApartReaders[name] == "" {
			t.Errorf("%s reads entries whose writer's right was not judged", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(recordApartReaders)) {
		if !found[name] {
			t.Errorf("%s reads none of them any more", name)
		}
	}
}

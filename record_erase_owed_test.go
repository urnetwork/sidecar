//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"fmt"
	"maps"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An index that names the turns it is told to, and whose CUT in parts waits at each ask.
type recordEraseOwedTestIndex struct {
	RecordEraseIndex
	keys [][indexIdByteCount]byte
	// the documents of the last ask, each with whether the index held it
	asked map[[indexIdByteCount]byte]bool
}

func (self *recordEraseOwedTestIndex) LogKind() protocol.RepoKind {
	return protocol.RepoKind_REPO_KIND_VAULT
}

func (self *recordEraseOwedTestIndex) DocumentsNamed(ctx context.Context, refId Id, prefix []byte, fenced bool) ([][indexIdByteCount]byte, error) {
	return self.keys, nil
}

func (self *recordEraseOwedTestIndex) CutParts(ctx context.Context, args *IndexCutPartsArgs) (*IndexCutPartsResult, error) {
	self.asked = map[[indexIdByteCount]byte]bool{}
	for _, document := range args.Documents {
		self.asked[document.Key] = document.Held
	}
	return &IndexCutPartsResult{}, nil
}

// The turns a look found after an erasure's CUT all go through their own, whatever a later try finds of them while a part
// waits: a stream's writer folds a turn of an entry that stands again, so the look finds it no more, and the versions of
// its file from before hold it still. The try after a restart asks for them as the first did.
func TestRecordEraseCutsTheTurnsAnEarlierTryOwes(t *testing.T) {
	keys := [][indexIdByteCount]byte{}
	for turn := range 4 {
		keys = append(keys, [indexIdByteCount]byte(evsTestId(fmt.Sprint("turn ", turn))))
	}
	eraser := &RecordEraser{
		record: &SidecarRecord{writer: &recordWriter{clock: newEvsTestClock()}}, store: newEvsTestStore(t), settings: DefaultRecordEraserSettings(),
	}
	cardId := evsTestId("card")
	journal := &recordEraseJournal{
		ErasureId: evsTestId("erasure"), LogId: evsTestId("log"), Documents: []*recordEraseJournalDocument{{Key: cardId.Bytes(), ThroughEpoch: true}},
		Cards: []*recordEraseJournalCard{{Key: cardId.Bytes(), StreamSidecarId: evsTestId("writer"), RefId: evsTestId("stream"), RunId: evsTestId("run")}},
	}
	for _, foundCount := range []int{4, 1, 0} {
		index, indexResult := &recordEraseOwedTestIndex{keys: keys[:foundCount]}, &RecordEraseIndexResult{}
		if _, err := eraser.indexParts(t.Context(), journal, index, nil, indexResult); err != nil || !indexResult.Waiting {
			t.Fatalf("with %d turns found: %+v %v", foundCount, indexResult, err)
		}
		want := map[[indexIdByteCount]byte]bool{}
		for turn, key := range keys {
			want[key] = turn < foundCount
		}
		if !maps.Equal(index.asked, want) {
			t.Fatalf("with %d turns found, the CUT lists %v, want %v", foundCount, index.asked, want)
		}
		journals, err := eraser.readJournals()
		if err != nil || len(journals) != 1 {
			t.Fatalf("the journals: %+v %v", journals, err)
		}
		journal = journals[0]
	}
}

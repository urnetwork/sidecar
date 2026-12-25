package sidecar

// A folder's months read several at a time.

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A store that holds each month's first index read back until meet of them wait at once, but for the months in alone,
// and counts the most months read together.
type testMailMeetingStore struct {
	*mailTestStore
	stateLock sync.Mutex
	alone     []MailYearMonth
	meet      int
	waiting   int
	most      int
	months    []MailYearMonth
	met       chan struct{}
}

// Holds a month's first list until enough of them are read together.
func (self *testMailMeetingStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if rest, ok := strings.CutPrefix(path, mailIndexFamily+"/"); ok {
		name, _, _ := strings.Cut(rest, "/")
		month, _ := ParseMailYearMonth(name)
		met := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if slices.Contains(self.months, month) {
				return nil
			}
			self.months = append(self.months, month)
			if self.meet == 0 || slices.Contains(self.alone, month) {
				return nil
			}
			self.waiting += 1
			self.most = max(self.most, self.waiting)
			if self.waiting < self.meet {
				return self.met
			}
			close(self.met)
			self.met, self.waiting = make(chan struct{}), 0
			return nil
		}()
		if met != nil {
			select {
			case <-met:
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
		}
	}
	return self.mailTestStore.Read(ctx, path, maxByteCount)
}

// A sparse folder of years is read several months at a time, and lists what a month after another does; a page two
// months fill reads no third.
func TestMailViewReadsASparseFoldersMonthsTogether(t *testing.T) {
	const monthCount = 10
	inner := newMailTestStore()
	months := []MailYearMonth{}
	for index := range monthCount {
		month := MailYearMonth(202601 + index)
		months = append(months, month)
		testMailAppend(t, inner, testMailIndexEntry(uint64(2*index), testMailDayMillis(month, 3)), testMailIndexEntry(uint64(2*index+1), testMailDayMillis(month, 9)))
	}
	slices.Reverse(months)
	settings := DefaultMailStoreSettings()
	settings.MonthAheadCount = 0
	want, _ := testMailListAll(t, testMailView(inner, nil, settings), MailFolderAll, "", 100)

	// eight months past the first two, four at a time
	settings = DefaultMailStoreSettings()
	settings.MonthAheadCount = 3
	store := &testMailMeetingStore{mailTestStore: inner, alone: months[:2], meet: 4, met: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	page, err := testMailView(store, nil, settings).List(ctx, &MailListArgs{Folder: MailFolderAll, Limit: 100})
	if err != nil {
		t.Fatalf("the months past the second are not read together: %v", err)
	}
	if got := testMailEntryNumbers(page.Entries); !slices.Equal(got, testMailEntryNumbers(want)) || len(got) != 2*monthCount || page.Next != nil {
		t.Errorf("listed %v, want %v", got, testMailEntryNumbers(want))
	}
	if store.most != 4 {
		t.Errorf("%d months were read together", store.most)
	}

	store = &testMailMeetingStore{mailTestStore: inner}
	page, err = testMailView(store, nil, settings).List(ctx, &MailListArgs{Folder: MailFolderAll, Limit: 4})
	if err != nil || len(page.Entries) != 4 || page.Next == nil {
		t.Fatalf("a page of two months: %+v, %v", page, err)
	}
	if !slices.Equal(store.months, months[:2]) {
		t.Errorf("a page of two months read %v", store.months)
	}
}

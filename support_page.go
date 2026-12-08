//go:build !ios_extension && !sidecar_http

// Passive paging over the committed items in one support state snapshot.

package sidecar

import (
	"cmp"
	"container/heap"
	"errors"
	"slices"
)

// A position in the newest-first order, with entries breaking ties. It stays usable if the item expires.
type supportPagePosition struct {
	updatedMillis int64
	entry         string
}

func supportPagePositionOf(item *supportItem) supportPagePosition {
	return supportPagePosition{updatedMillis: item.UpdatedMillis, entry: item.Entry}
}

func (self supportPagePosition) compare(other supportPagePosition) int {
	return cmp.Or(cmp.Compare(other.updatedMillis, self.updatedMillis), cmp.Compare(self.entry, other.entry))
}

type supportPageMessage struct {
	*SupportReadMessage
	unread bool
}

type supportPageItem struct {
	stub     *SupportItemStub
	messages []supportPageMessage
}

// The selected entries, with the last in page order at the heap's root.
type supportPageHeap []*supportItem

func (self supportPageHeap) Len() int {
	return len(self)
}

func (self supportPageHeap) Less(i, j int) bool {
	return supportPagePositionOf(self[i]).compare(supportPagePositionOf(self[j])) > 0
}

func (self supportPageHeap) Swap(i, j int) {
	self[i], self[j] = self[j], self[i]
}

func (self *supportPageHeap) Push(value any) {
	*self = append(*self, value.(*supportItem))
}

func (self *supportPageHeap) Pop() any {
	items := *self
	last := len(items) - 1
	item := items[last]
	items[last] = nil
	*self = items[:last]
	return item
}

var errSupportPageInvalidSnapshot = errors.New("support: invalid conversation snapshot")

// Projects the original person's own isolated view of the member snapshot. The caller must already have
// authorized that person outside an agent run. Attached agents use the existing taint path and their own read
// markers. The page is capped by the conversation's retention limit. A nil position means there are no more items.
func supportPageOf(state *supportState, after *supportPagePosition, limit int, settings *SupportSettings) ([]supportPageItem, *supportPagePosition, error) {
	limit = min(limit, settings.ConversationMaxItemCount)
	if limit <= 0 {
		return []supportPageItem{}, nil, nil
	}
	if state == nil {
		return nil, nil, errSupportPageInvalidSnapshot
	}
	selected := make(supportPageHeap, 0, min(limit, len(state.Items)))
	hasMore := false
	for _, item := range state.Items {
		if item == nil || !supportEntryPattern.MatchString(item.Entry) {
			return nil, nil, errSupportPageInvalidSnapshot
		}
		position := supportPagePositionOf(item)
		if after != nil && position.compare(*after) <= 0 {
			continue
		}
		if len(selected) < limit {
			heap.Push(&selected, item)
			continue
		}
		hasMore = true
		if position.compare(supportPagePositionOf(selected[0])) < 0 {
			selected[0] = item
			heap.Fix(&selected, 0)
		}
	}

	// The legacy state decoder accepts null message pointers. Check the whole page before projecting any of it.
	for _, item := range selected {
		if slices.Contains(item.Messages, nil) {
			return nil, nil, errSupportPageInvalidSnapshot
		}
	}
	var next *supportPagePosition
	if hasMore {
		position := supportPagePositionOf(selected[0])
		next = &position
	}
	items := make([]supportPageItem, len(selected))
	for i := len(items) - 1; i >= 0; i-- {
		item := heap.Pop(&selected).(*supportItem)
		result := supportReadResultOf(item, 0)
		readThrough := item.ReadThrough[""]
		messages := make([]supportPageMessage, len(result.Messages))
		for i, message := range result.Messages {
			messages[i] = supportPageMessage{
				SupportReadMessage: message,
				unread:             message.Reply && message.Text != "" && readThrough < message.Seq,
			}
		}
		items[i] = supportPageItem{stub: item.stub(""), messages: messages}
	}
	return items, next, nil
}

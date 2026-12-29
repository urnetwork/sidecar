//go:build !ios_extension && !sidecar_http && (!js || (wasm && sidecar_page))

// What a screen is shown of a run's record, as harness_shown.go shows its events (DESIGN-COMPUTE §37.11): a value that the
// person redacted reads as its marker, also in what was sealed before the redaction and holds it as written (§37.9). In a
// range of a large part, whose reader goes on by its bytes, it reads as stars.

package sidecar

import "context"

// How far around a range of a part a value is looked for that lies across its ends.
const sessionPartShownMargin = 4096

// Masks each node's item. One that can't be checked is withheld.
func (self *SessionPage) mask(list *RedactionList) {
	if list == nil {
		return
	}
	if redacts, err := list.redactsShown(); err == nil && !redacts {
		return
	}
	projection := scrubHistory{RedactionList: list}
	for _, node := range self.Nodes {
		if len(node.Item) == 0 {
			continue
		}
		item, _, err := projection.projectHistoryJson(node.Item)
		if err != nil {
			node.Item, node.Invalid = nil, err.Error()
			continue
		}
		node.Item = item
	}
}

// Reads one page of a run as its person may see it.
func (self *Sidecar) shownSessionPage(ctx context.Context, reader *SessionReader, args *SessionPageArgs) (*SessionPage, error) {
	page, err := reader.Page(ctx, args)
	if err != nil {
		return nil, err
	}
	page.mask(self.historyList())
	return page, nil
}

// Reads a range of a part as its person may see it.
func (self *Sidecar) shownSessionPart(ctx context.Context, reader *SessionReader, args *SessionPartArgs) (*SessionPartRange, error) {
	return sessionPartShown(ctx, self.historyList(), args, reader.Part)
}

// What read answers of a part, with list's values masked in it: nothing more than asked is shown, and a value that lies
// across the range's ends is found by reading a little around it.
func sessionPartShown(ctx context.Context, list *RedactionList, args *SessionPartArgs,
	read func(ctx context.Context, args *SessionPartArgs) (*SessionPartRange, error)) (*SessionPartRange, error) {
	part, err := read(ctx, args)
	if err != nil || list == nil {
		return part, err
	}
	switch redacts, err := list.redactsShown(); {
	case err != nil:
		return nil, err
	case !redacts:
		return part, nil
	}
	begin := max(0, part.Offset-sessionPartShownMargin)
	end := min(part.Size, part.Offset+int64(len(part.Data))+sessionPartShownMargin)
	around := []byte{}
	for at := begin; at < end; at = begin + int64(len(around)) {
		wider := *args
		wider.Offset, wider.FromEnd, wider.Count = at, false, int(end-at)
		piece, err := read(ctx, &wider)
		if err != nil {
			return nil, err
		}
		if len(piece.Data) == 0 {
			break
		}
		around = append(around, piece.Data...)
	}
	starred, err := (scrubHistory{RedactionList: list}).starHistory(around)
	if err != nil {
		return nil, err
	}
	from := part.Offset - begin
	if int64(len(starred)) < from+int64(len(part.Data)) {
		return nil, ErrSessionPartAway
	}
	shown := *part
	shown.Data = starred[from : from+int64(len(part.Data))]
	return &shown, nil
}

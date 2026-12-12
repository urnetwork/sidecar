//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"io"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Stages the local projection or just the selected holder's Signed Genesis.
func decodeLocalConfigProjectionBlobs(input io.Reader, store SidecarStore, limit int64, genesisOnly bool) (*ConfigProjectionBlobPage, error) {
	if store == nil {
		return nil, ErrSidecarApiArgs
	}
	page := &ConfigProjectionBlobPage{}
	staged := newLocalConfigProjection(store, limit)
	defer staged.close()
	err := readConfigProjectionWire(input, limit, page, false, func(field string, wire *bridge.ConfigLogJSONReader) error {
		var err error
		switch {
		case field == "genesis":
			staged.genesis, err = staged.readValue(wire, staged.genesis)
		case genesisOnly:
			err = wire.ReadArray(func() error {
				value, _, err := readConfigProjectionValue(wire, true, nil)
				if err != nil {
					return err
				}
				_, err = copyConfigProjectionValue(io.Discard, value, limit)
				return err
			})
		case field == "entries":
			staged.entries, err = staged.readList(wire, staged.entries)
		case field == "rows":
			staged.rows, err = staged.readList(wire, staged.rows)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := staged.materialize(store, NewBlobBudget(0), page); err != nil {
		return nil, errors.Join(err, page.Close())
	}
	return page, nil
}

// The wire has ended. Keep one sealed copy of the final visible records for
// verification and discard every superseded field and its backing extents.
func (self *localConfigProjection) materialize(store SidecarStore, budget *BlobBudget, page *ConfigProjectionBlobPage) error {
	content, index := NewBlobWriter(store, budget), NewBlobWriter(store, budget)
	defer content.Abort()
	defer index.Abort()
	var contentOffset, indexOffset int64
	appendValue := func(span configProjectionSpan) error {
		head := newConfigProjectionExtentReader(self.values, self.index, span)
		reader := io.NewSectionReader(head, 0, span.size)
		size, err := appendConfigProjectionValue(content, index, contentOffset, reader, self.limit)
		if err != nil {
			return err
		}
		contentOffset += size
		indexOffset += configProjectionIndexByteCount
		return nil
	}
	if self.genesis.size != 0 {
		page.genesis = configProjectionIndexSpan{start: indexOffset, count: 1}
		if err := appendValue(self.genesis); err != nil {
			return err
		}
	}
	appendList := func(list configProjectionSpan, target *configProjectionIndexSpan) error {
		*target = configProjectionIndexSpan{start: indexOffset, count: int(list.size / configProjectionSpanByteCount)}
		reader := newConfigProjectionExtentReader(self.slots, self.index, list)
		for at := int64(0); at < list.size; at += configProjectionSpanByteCount {
			value, err := readConfigProjectionSpan(reader, at)
			if err != nil {
				return err
			}
			if err := appendValue(value); err != nil {
				return err
			}
		}
		return nil
	}
	if err := appendList(self.entries, &page.entries); err != nil {
		return err
	}
	if err := appendList(self.rows, &page.rows); err != nil {
		return err
	}
	var err error
	page.content, err = content.Blob()
	if err != nil {
		return err
	}
	page.index, err = index.Blob()
	return err
}

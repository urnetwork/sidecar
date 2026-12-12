//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
)

// Hashes the complete signed Genesis directly from its stored bytes.
func storageConfigGenesisDigest(body BlobSource) ([sha256.Size]byte, error) {
	digest := sha256.New()
	if _, err := io.Copy(digest, io.NewSectionReader(body, 0, body.Size())); err != nil {
		return [sha256.Size]byte{}, err
	}
	return [sha256.Size]byte(digest.Sum(nil)), nil
}

// Streams a projection into sealed storage for the caller to read and close.
func (self *StorageLogClient) readConfigProjectionBlobs(ctx context.Context, after uint64, store SidecarStore) (*ConfigProjectionBlobPage, error) {
	var page *ConfigProjectionBlobPage
	decode := storageLogSuccessDecoder(func(body io.Reader, limit int64) error {
		var err error
		page, err = decodeLocalConfigProjectionBlobs(body, store, limit, false)
		return err
	})
	if err := self.readConfigProjection(ctx, after, decode); err != nil {
		return nil, err
	}
	return page, nil
}

// Check the complete framing at a page boundary without opening the body for routing.
func (self *ConfigProjectionBlobPage) entryPosition(i int) (uint64, error) {
	source, err := self.Entry(i)
	if err != nil {
		return 0, err
	}
	entry, err := readStorageJoinEntry(source)
	if errors.Is(err, ErrRecordDepositInvalid) {
		return 0, ErrConfigEntryMalformed
	}
	if err != nil {
		return 0, err
	}
	return entry.GetN(), nil
}

// One follower read owns the decoder's append streams and the resulting page.
// Abort cannot report removal errors. Keep the first one through the end of
// decoding, including when the read itself fails.
type storageFollowerPageScratch struct {
	SidecarStore
	once  sync.Once
	first error
}

// A missing file is a successful Remove. Retry a failed removal while we
// still own its name, before Abort or Close releases the chunk. Preserve
// the first failure even on recovery. A persistent failure is left to the
// sealed store's startup sweep.
func (self *storageFollowerPageScratch) Remove(name string) error {
	err := self.SidecarStore.Remove(name)
	if err != nil {
		if retry := self.SidecarStore.Remove(name); retry != nil {
			err = errors.Join(err, retry)
		}
		self.once.Do(func() { self.first = err })
	}
	return err
}

// Gives the native follower an indexed page only after complete local framing.
// A continuation checks any repeated Genesis without keeping a second copy.
func (self *StorageLogClient) readIndexedFollowerPage(ctx context.Context, after uint64, store SidecarStore) (*ConfigProjection, *[sha256.Size]byte, error) {
	if store == nil {
		return nil, nil, ErrSidecarApiArgs
	}
	// Select the sealed scratch twin before wrapping the store. The decoder
	// has finished all staging cleanup by the time its synchronous read returns.
	scratch := &storageFollowerPageScratch{SidecarStore: scratchStoreOf(store)}
	page, err := self.readConfigProjectionBlobs(ctx, after, scratch)
	if scratch.first != nil {
		if page != nil {
			err = errors.Join(err, page.Close())
		}
		return nil, nil, errors.Join(err, scratch.first)
	}
	if err != nil {
		return nil, nil, err
	}
	projection := &ConfigProjection{Tip: page.Tip, More: page.More, index: page}
	genesis, err := page.Genesis()
	if err != nil {
		return nil, nil, projection.finish(err)
	}
	if genesis == nil {
		return projection, nil, nil
	}
	var digest [sha256.Size]byte
	if after == 0 {
		projection.SignedGenesis, err = configProjectionBytes(genesis)
		digest = sha256.Sum256(projection.SignedGenesis)
	} else {
		digest, err = storageConfigGenesisDigest(genesis)
	}
	if err != nil {
		return nil, nil, projection.finish(err)
	}
	return projection, &digest, nil
}

// The successor proof consumes the whole reply and stages only Signed
// Genesis. The scratch copy preserves local repeated-field decoding.
func (self *StorageLogClient) readConfigGenesisDigest(ctx context.Context, store SidecarStore) ([sha256.Size]byte, bool, error) {
	var digest [sha256.Size]byte
	var found bool
	decode := storageLogSuccessDecoder(func(body io.Reader, limit int64) error {
		page, err := decodeLocalConfigProjectionBlobs(body, store, limit, true)
		if err != nil {
			return err
		}
		genesis, err := page.Genesis()
		if err == nil && genesis != nil {
			digest, err = storageConfigGenesisDigest(genesis)
			found = err == nil
		}
		return errors.Join(err, page.Close())
	})
	if err := self.readConfigProjection(ctx, 0, decode); err != nil {
		return [sha256.Size]byte{}, false, err
	}
	return digest, found, nil
}

//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ConfigSequencerRetentionSettings struct {
	KeepAfterNewerBase time.Duration
	DeleteMaxCount     int
	ListPageCount      int
}

func DefaultConfigSequencerRetentionSettings() *ConfigSequencerRetentionSettings {
	return &ConfigSequencerRetentionSettings{
		KeepAfterNewerBase: 30 * 24 * time.Hour,
		DeleteMaxCount:     1000,
		ListPageCount:      500,
	}
}

type ConfigSequencerRetention struct {
	Point        uint64
	DeletedCount int
	More         bool
}

func configSequencerRetentionPoint(bases []configSequencerBase, now time.Time, keep time.Duration) uint64 {
	for i := len(bases) - 1; 0 <= i; i-- {
		base := bases[i]
		if now.Sub(time.UnixMilli(base.timeMs)) < keep {
			continue
		}
		point := base.foldedThrough + 1
		if i != 0 {
			point = min(point, bases[i-1].pin.GetVersion())
		}
		return max(point, 1)
	}
	return 1
}

// Keeps entry 0 and every entry at or above the newest eligible retention
// point. The same network's appends and adoptions are serialized with this pass.
func (self *ConfigSequencer) Retain(ctx context.Context, id Id, now time.Time, settings *ConfigSequencerRetentionSettings) (*ConfigSequencerRetention, error) {
	if settings == nil {
		settings = DefaultConfigSequencerRetentionSettings()
	}
	if settings.KeepAfterNewerBase < 0 || settings.DeleteMaxCount <= 0 || settings.ListPageCount <= 0 {
		return nil, errors.New("invalid authorization-log retention settings")
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, err
	}
	if network.checkpoint.restoring() {
		return nil, configSequencerRestoreRequired()
	}
	if err := self.catchUp(ctx, network); err != nil {
		return nil, err
	}
	point := configSequencerRetentionPoint(network.bases, now, settings.KeepAfterNewerBase)
	result := &ConfigSequencerRetention{Point: point}
	if point <= 1 {
		return result, nil
	}

	remove := func(object *BlobInfo) error {
		if result.DeletedCount == settings.DeleteMaxCount {
			result.More = true
			return nil
		}
		err := self.cluster.Delete(WithBlobUnmodified(ctx, object.LastModified), object.Key)
		var unknown *BlobUnknownError
		if errors.As(err, &unknown) {
			_, headErr := self.cluster.Head(ctx, object.Key)
			if errors.Is(headErr, ErrBlobNotFound) {
				err = nil
			}
		}
		if err != nil {
			return err
		}
		result.DeletedCount++
		return nil
	}
	err = self.walkRetention(ctx, ConfigEntryKeyPrefix(id), ConfigEntryKey(id, 0), settings.ListPageCount, func(object *BlobInfo) (bool, error) {
		position, ok := ParseConfigEntryKey(id, object.Key)
		if !ok || position == 0 {
			return false, nil
		}
		if point <= position {
			return true, nil
		}
		err := remove(object)
		return result.More, err
	})
	if err != nil || result.More {
		return result, err
	}

	keepRows := map[[sha256.Size]byte]bool{}
	firstKept := 0
	for i, base := range network.bases {
		if base.pin.GetVersion() < point {
			delete(network.basePins, base.digest)
			firstKept = i + 1
		} else {
			keepRows[base.rowsSha256] = true
		}
	}
	if 0 < firstKept {
		network.bases = append([]configSequencerBase(nil), network.bases[firstKept:]...)
	}
	prefix := "projrows/" + id.String() + "/"
	err = self.walkRetention(ctx, prefix, "", settings.ListPageCount, func(object *BlobInfo) (bool, error) {
		member, ok := strings.CutPrefix(object.Key, prefix)
		if !ok {
			return false, nil
		}
		hexText, ok := strings.CutSuffix(member, "/_")
		if !ok {
			return false, nil
		}
		digest, err := hex.DecodeString(hexText)
		if err != nil || len(digest) != sha256.Size || ConfigRowsKey(id, digest) != object.Key ||
			keepRows[[sha256.Size]byte(digest)] || now.Sub(object.LastModified) < settings.KeepAfterNewerBase {
			return false, nil
		}
		err = remove(object)
		return result.More, err
	})
	return result, err
}

func (self *ConfigSequencer) walkRetention(ctx context.Context, prefix string, start string, limit int, visit func(*BlobInfo) (bool, error)) error {
	for {
		objects, more, err := self.cluster.List(ctx, prefix, start, limit)
		if err != nil {
			return err
		}
		for _, object := range objects {
			if object.Key <= start {
				return fmt.Errorf("retention listing at %s did not advance", prefix)
			}
			start = object.Key
			if stop, err := visit(object); stop || err != nil {
				return err
			}
		}
		if !more {
			return nil
		}
		if len(objects) == 0 {
			return fmt.Errorf("empty retention page at %s with more keys", prefix)
		}
	}
}

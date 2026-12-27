//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"strconv"
	"testing"
)

// Every file is named once, in parts that a push holds, and a part that fails says how many are gone and ends the pass.
func TestRecordRetentionBasesInParts(t *testing.T) {
	paths := []string{}
	for i := range recordRetentionBasePathCount*2 + 3 {
		paths = append(paths, strconv.Itoa(i))
	}
	named, sizes := []string{}, []int{}
	removed, err := recordRetentionBaseParts(paths, func(part []string) (int, error) {
		named, sizes = append(named, part...), append(sizes, len(part))
		return len(part), nil
	})
	if err != nil || removed != len(paths) || !slices.Equal(named, paths) || !slices.Equal(sizes, []int{recordRetentionBasePathCount, recordRetentionBasePathCount, 3}) {
		t.Fatalf("%d of %d in parts of %v: %v", removed, len(paths), sizes, err)
	}
	refused, calls := errors.New("refused"), 0
	removed, err = recordRetentionBaseParts(paths, func(part []string) (int, error) {
		if calls += 1; calls == 2 {
			return 0, refused
		}
		return len(part) - 1, nil
	})
	if !errors.Is(err, refused) || removed != recordRetentionBasePathCount-1 || calls != 2 {
		t.Fatalf("a part that fails: %d removed in %d calls, %v", removed, calls, err)
	}
	if removed, err := recordRetentionBaseParts(nil, func(part []string) (int, error) { return 0, refused }); removed != 0 || err != nil {
		t.Fatalf("nothing to remove: %d, %v", removed, err)
	}
}

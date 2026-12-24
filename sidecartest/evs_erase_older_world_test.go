//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package sidecartest

import (
	"bytes"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// EraseOlderVersions on a real engine, as the erasures that rewrite a standing file use it (§11.12's closure row): of a
// path of more versions than one History answers it destroys the older ones' keys in ERASEs that say nothing complete,
// and leaves what one CLOSURE may list. The standing version reads until that CLOSURE and after it, a second call goes on
// where the first ended, and with the ERASE after the CLOSURE no older version has a key.
func TestEvsEraseOlderVersionsLeavesOneClosuresWorthEndToEnd(t *testing.T) {
	world := newDepositWorld(t)
	ctx := t.Context()
	size := eraseVersionsSizeOf()
	_, writer, _ := size.vault(t, world)
	const path = "i/202612/7"
	eraseVersionsWrite(t, writer, path, size.lifeCount)
	slotIds, versionCount := eraseVersionsSlots(t, writer, path)
	history, err := writer.History(ctx, &sidecar.EvsReadArgs{Path: path, VersionCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	standing := history.Versions[0]
	reads := func(repo *sidecar.EvsRepo) {
		t.Helper()
		out := &bytes.Buffer{}
		if _, err := repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, out); err != nil || out.String() != "the standing version" {
			t.Fatalf("the standing version reads %q: %v", out, err)
		}
	}

	args := &sidecar.EvsEraseOlderArgs{ErasureId: sidecar.NewId(), Note: []byte("a synthetic note"), Paths: []string{path}}
	_, eraser, _ := size.vault(t, world)
	left, err := eraser.EraseOlderVersions(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if len(standing.SlotIds) == 0 || left.Keys[0].SlotId != standing.SlotIds[0] || size.portionKeyCount+len(standing.SlotIds) < len(left.Keys) || left.ErasedKeyCount+len(left.Keys) != len(slotIds) {
		t.Fatalf("%d keys destroyed and %d left of %d", left.ErasedKeyCount, len(left.Keys), len(slotIds))
	}
	erasures, err := writer.ReadErasures(ctx, 0)
	if err != nil || len(erasures) < 2 {
		t.Fatalf("%d ERASEs: %v", len(erasures), err)
	}
	for _, erasure := range erasures {
		if erasure.Complete || erasure.ErasureId != args.ErasureId || string(erasure.Note) != "a synthetic note" || size.portionKeyCount < len(erasure.Keys) {
			t.Fatalf("an ERASE of older versions: complete %t, %d keys, note %q", erasure.Complete, len(erasure.Keys), erasure.Note)
		}
	}
	reads(writer)

	// a restart: the same erasure on a device with nothing kept
	_, fresh, freshTransport := size.vault(t, world)
	again, err := fresh.EraseOlderVersions(ctx, args)
	if err != nil || again.ErasedKeyCount != 0 || len(again.Keys) != len(left.Keys) {
		t.Fatalf("the second call: %+v, %v", again, err)
	}
	if requestCount := len(freshTransport.requests()); versionCount-size.portionKeyCount < requestCount {
		t.Errorf("the second call sent %d requests for %d versions", requestCount, versionCount)
	}

	if _, err := fresh.Closure(ctx, &sidecar.EvsClosureArgs{
		ErasureId: args.ErasureId, Erased: again.Keys,
		Writes: []*sidecar.EvsPathWrite{{Path: path, Content: strings.NewReader("the standing version"), IfVersion: &standing.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Erase(ctx, &sidecar.EvsEraseArgs{ErasureId: args.ErasureId, Keys: again.Keys, Complete: true}); err != nil {
		t.Fatal(err)
	}
	if left, completes := eraseVersionsLeft(t, size, writer, path); left != 1 || !completes[len(completes)-1] {
		t.Fatalf("%d slots hold a key, and the ERASEs say complete %v", left, completes)
	}
	reads(writer)
}

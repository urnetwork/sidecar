//go:build !ios_extension && !sidecar_http

// What this device told its person of settings of theirs that stopped counting (DESIGN-COMPUTE.md §55.6): once for each row
// and reason, whichever run finds it first. The marks are a file in the Harness's sealed folder. The person's config, which
// only their own act changes, holds none.

package sidecar

import (
	"encoding/json"
	"errors"
	"io"
)

// The name of the marks' file.
const harnessTunedToldName = "tuned-told"

// Settings of the person's that no longer count.
type HarnessTunedEnd struct {
	Model string            `json:"model"`
	Stale HarnessTunedStale `json:"stale"`

	// the row and what is said of it, which the mark names
	mark string
}

// How a row that doesn't count for entry has ended, nil for none and for one that counts. What changed in the model, the
// release or the Harness is all one to the person, so it is told as one.
func harnessTunedEndOf(entry *InferCatalogEntry, tuned map[string]*HarnessTunedRow) *HarnessTunedEnd {
	model := HarnessTunedModel(entry)
	row := tuned[model]
	if row == nil {
		return nil
	}
	stale := row.stale(entry)
	if stale == "" {
		return nil
	}
	said := string(stale)
	if stale != HarnessTunedStaleDevice && stale != HarnessTunedStaleOther {
		said = "fit"
	}
	return &HarnessTunedEnd{Model: model, Stale: stale, mark: row.TuningId + " " + row.Device.String() + " " + said}
}

// The end of the person's settings that agent's run found as it started, for whoever shows it to them now. Nil where there is
// none, and where this device told them before.
func (self *Harness) tellTunedEnd(agent HarnessAgent) *HarnessTunedEnd {
	inner, ok := agent.(*harnessAgent)
	if !ok || inner.tunedEnd == nil {
		return nil
	}
	open, ok := self.openRuns.(*harnessStoreOpenRuns)
	if !ok || open == nil {
		return nil
	}
	first, err := open.markTunedTold(inner.tunedEnd)
	if err != nil {
		// told again is better than never
		self.log.Warningf("[harness]that a person's settings ended was not noted as told: %v", err)
		return inner.tunedEnd
	}
	if !first {
		return nil
	}
	return inner.tunedEnd
}

// Notes that the person hears of end now, and reports whether they hadn't before.
func (self *harnessStoreOpenRuns) markTunedTold(end *HarnessTunedEnd) (bool, error) {
	store, err := self.store()
	if err != nil {
		return false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	told, err := readHarnessTunedTold(store)
	if err != nil {
		return false, err
	}
	if told[end.Model] == end.mark {
		return false, nil
	}
	told[end.Model] = end.mark
	encoded, err := json.Marshal(told)
	if err != nil {
		return false, err
	}
	writer, err := store.Create(harnessTunedToldName)
	if err != nil {
		return false, err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return false, err
	}
	return true, writer.Commit()
}

// The marks by model, none where the device has no file of them or one that doesn't read.
func readHarnessTunedTold(store SidecarStore) (map[string]string, error) {
	told := map[string]string{}
	reader, err := store.Open(harnessTunedToldName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return told, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(reader)
	if err != nil && !errors.Is(err, ErrSidecarStoreFailed) {
		return nil, err
	}
	if err != nil || json.Unmarshal(encoded, &told) != nil || told == nil {
		return map[string]string{}, nil
	}
	return told, nil
}

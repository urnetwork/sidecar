//go:build !ios_extension && !sidecar_http

// Wrong blocks and missed senders are separate per-month counters in
// this device's encrypted local store. No name, decision or sender key is
// part of the counts, and nothing reads them into telemetry (D-BW-11).
package sidecar

import (
	"encoding/json"
	"errors"
	"io"
	"time"
)

// This mailbox's two independent local quality counters for a UTC month.
type mailBlockCounts struct {
	Wrong  int `json:"wrong"`
	Missed int `json:"missed"`
}

// Loads the month's totals and atomically adds any observed changes.
func (self *MailClient) blockCounts(mailbox Id, at time.Time, wrong, missed int) mailBlockCounts {
	var counts mailBlockCounts
	if self.store == nil || mailbox == (Id{}) {
		return counts
	}
	name := "mail-block-" + mailbox.String() + "-" + at.UTC().Format("200601") + ".json"
	self.blocks.countsLock.Lock()
	defer self.blocks.countsLock.Unlock()
	if reader, err := self.store.Open(name); err == nil {
		data, readErr := io.ReadAll(io.LimitReader(reader, int64(self.settings.Vault.blockSettings().CountsMaxByteCount)+1))
		reader.Close()
		if readErr != nil || len(data) > self.settings.Vault.blockSettings().CountsMaxByteCount || json.Unmarshal(data, &counts) != nil {
			return mailBlockCounts{}
		}
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		return counts
	}
	if wrong == 0 && missed == 0 {
		return counts
	}
	counts.Wrong += wrong
	counts.Missed += missed
	data, err := json.Marshal(counts)
	if err != nil {
		return counts
	}
	writer, err := self.store.Create(name)
	if err != nil {
		return counts
	}
	defer writer.Close()
	if _, err := writer.Write(data); err == nil {
		_ = writer.Commit()
	}
	return counts
}

// Shows fewer spam suggestions as the person reverses more blocks.
func (self mailBlockCounts) reduceSpam(settings *MailBlockSettings, candidates []*mailBlockCandidate) []*mailBlockCandidate {
	if self.Wrong <= 0 {
		return candidates
	}
	total := 0
	for _, candidate := range candidates {
		if candidate.card.Kind == "spam" {
			total++
		}
	}
	remaining := max(1, min(total, settings.BatchSize)-self.Wrong)
	filtered := make([]*mailBlockCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.card.Kind == "spam" {
			if remaining == 0 {
				continue
			}
			remaining--
		}
		filtered = append(filtered, candidate)
	}
	return filtered
}

// Counts a manual recovery from Blocked or a missed spam message in the inbox.
func (self *MailClient) noteBlockMoves(mailbox Id, entries []*MailViewEntry, flags *MailInboxFlags) {
	if flags.fromBlock {
		return
	}
	wrong, missed := 0, 0
	for _, entry := range entries {
		if entry.RepoId != mailbox {
			continue
		}
		current := entry.Flags
		if current == nil {
			current = &MailFlags{}
		}
		if flags.Trash != nil && !*flags.Trash && current.Trash && current.HasLabel(MailLabelBlocked) {
			wrong++
		}
		if flags.Verdict == MailInboxVerdictSpam && !entry.Spam && !current.Trash && !current.HasLabel(MailLabelArchive) && !current.HasLabel(MailLabelSent) {
			missed++
		}
	}
	if wrong+missed != 0 {
		self.blockCounts(mailbox, self.clock.Now(), wrong, missed)
	}
}

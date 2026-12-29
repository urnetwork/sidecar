//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.7's transcript row: transcript_path, the harness's JSONL, tailed at Stop, SubagentStop, PreCompact and
// SessionEnd and every Ingest.TranscriptTailInterval while the run lives. The tail is line-framed: only whole lines
// are taken, from the byte after the last one read, so a secret never splits across two reads and the redactor sees
// each line whole. A line over PayloadByteCount is cut there, truncated, and the rest of it skipped, a truncation
// gap. A file shorter than the offset was rewritten: the tail starts over and counts a missed_event, since what
// stood before is unknown. Cursor's null path, or a path that cannot be opened, is a gap once per run. The offset
// and next line number persist in the run's ingest state, so a restart resumes where it left. A line holding a
// web_search result is replaced whole by its stub line before it is redacted (DESIGN-COMPUTE §24.9), keeping the
// framing. A long line waits for its newline too. A transcript the person had rewritten in place (DESIGN-COMPUTE §37.13) is found again by line
// (ingest_stores.go).

package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Tails the run's transcript now, appending one transcript entry per read of up to PayloadByteCount of whole lines,
// until no whole line remains. The run's lock is held.
func (self *Ingest) tailTranscriptWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor) {
	state := run.state
	if state.TranscriptPath == "" {
		run.threadAssistant = ""
		if !state.TranscriptGapped {
			state.TranscriptGapped = true
			run.dirty = true
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		}
		return
	}
	file, err := self.openTranscriptWithLock(run)
	if err != nil {
		run.threadAssistant = ""
		if !state.TranscriptGapped {
			state.TranscriptGapped = true
			run.dirty = true
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		}
		return
	}
	defer file.Close()
	defer self.keepPlaceWithLock(run, file)
	info, err := file.Stat()
	if err != nil {
		run.threadAssistant = ""
		return
	}
	if info.Size() < state.TranscriptAt {
		// rewritten under us: what stood before the rewrite is gone
		run.threadAssistant = ""
		state.TranscriptAt = 0
		state.TranscriptLine = 1
		run.dirty = true
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
	}
	if state.TranscriptLine == 0 {
		state.TranscriptLine = 1
	}
	cap := self.settings.PayloadByteCount
	for {
		if err := ctx.Err(); err != nil {
			run.threadAssistant = ""
			return
		}
		chunk, err := ingestReadChunk(file, state.TranscriptAt, cap+1)
		if err != nil {
			run.threadAssistant = ""
			return
		}
		lines, consumed, lineCount, truncated := ingestFrameLines(chunk, cap)
		if lineCount == 0 {
			return
		}
		if truncated {
			// the rest of the long line goes unseen: skip to its end
			skipped, ended, err := ingestSkipLine(file, state.TranscriptAt+consumed, self.settings.TranscriptSkipByteCount)
			if err != nil {
				run.threadAssistant = ""
				return
			}
			if !ended {
				// a long line still being written waits for its newline as a short one does: read as two, its end
				// would stand as a line of its own, where a secret may be cut, and every later line's number be off
				return
			}
			consumed += skipped
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
		}
		stubbed, ok := self.stubLinesWithLock(run, lines)
		if !ok {
			run.threadAssistant = ""
			// the matcher could not read: nothing of a chunk that may hold a result is kept (§24.9), and the tail moves on
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
			state.TranscriptAt += consumed
			state.TranscriptLine += uint64(lineCount)
			run.dirty = true
			if int64(len(chunk)) <= cap {
				return
			}
			continue
		}
		redacted := self.redact(ctx, run, redactor, stubbed)
		self.noteVendorCopiesWithLock(run, redactor, stubbed)
		if truncated {
			// the line was cut before the redactor read it, maybe inside a value
			redacted = redactor.WithoutCutEnd(redacted)
		}
		redacted, cut := ingestCutRedacted(redactor, redacted, cap)
		if cut && !truncated {
			truncated = true
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
		}
		firstLine := state.TranscriptLine
		sealed, _ := self.appendEntryWithLock(ctx, run, &ingestEntry{
			kind:   sidecar.RecordKindTranscript,
			source: sidecar.RecordSourceHook,
			body: &protocol.TranscriptBody{
				FirstLine: firstLine,
				LineCount: uint32(lineCount),
				Lines:     redacted,
				Truncated: truncated,
			},
			byteCount:      int64(len(redacted)),
			coverageSource: sidecar.RecordCoverageSourceTranscript,
		})
		// consumed either way: a dropped chunk is the oversize gap appendWithLock counted, and the tail moves on
		if sealed != nil && !truncated {
			run.threadAssistant = ingestThreadLastMessage(state.Harness, redacted, run.threadAssistant)
		} else {
			run.threadAssistant = ""
		}
		state.TranscriptAt += consumed
		state.TranscriptLine += uint64(lineCount)
		run.dirty = true
		if int64(len(chunk)) <= cap {
			return
		}
	}
}

// lines with each line holding a web_search result replaced whole by its stub line (DESIGN-COMPUTE §24.9), so the
// line count stays the tail's; false where the matcher could not read. The run's lock is held.
func (self *Ingest) stubLinesWithLock(run *ingestRun, lines []byte) ([]byte, bool) {
	stubber := self.stubberWithLock(run)
	stubbed := make([]byte, 0, len(lines))
	for _, line := range bytes.SplitAfter(lines, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		replaced, _, err := stubber.StubLine(line)
		if err != nil {
			return nil, false
		}
		stubbed = append(stubbed, replaced...)
	}
	return stubbed, true
}

// Up to byteCount bytes of file from offset.
func ingestReadChunk(file *os.File, offset int64, byteCount int64) ([]byte, error) {
	chunk := make([]byte, byteCount)
	read, err := file.ReadAt(chunk, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return chunk[:read], nil
}

// The whole lines at the start of chunk within cap: the bytes through the last newline inside cap, how many bytes
// they take and how many lines; or, with no newline inside cap and the chunk past it, the first cap bytes as one
// truncated line.
func ingestFrameLines(chunk []byte, cap int64) (lines []byte, consumed int64, lineCount int, truncated bool) {
	window := chunk
	if cap < int64(len(window)) {
		window = window[:cap]
	}
	last := bytes.LastIndexByte(window, '\n')
	if last < 0 {
		if int64(len(chunk)) <= cap {
			// a partial last line waits for its newline
			return nil, 0, 0, false
		}
		cut, _ := ingestCut(window, cap)
		return cut, int64(len(cut)), 1, true
	}
	lines = window[:last+1]
	return lines, int64(len(lines)), bytes.Count(lines, []byte{'\n'}), false
}

// Skips to the byte after the next newline from offset, reading bufferByteCount at a time, answering how many bytes
// that is; ended is false where the file has no newline there yet.
func ingestSkipLine(file *os.File, offset int64, bufferByteCount int) (skipped int64, ended bool, err error) {
	buffer := make([]byte, max(bufferByteCount, 1))
	for {
		read, err := file.ReadAt(buffer, offset+skipped)
		if read == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				return skipped, false, err
			}
			return skipped, false, nil
		}
		if at := bytes.IndexByte(buffer[:read], '\n'); 0 <= at {
			return skipped + int64(at) + 1, true, nil
		}
		skipped += int64(read)
		if err != nil {
			return skipped, false, nil
		}
	}
}

// Arms the periodic tail, every TranscriptTailInterval, while the run lives, none once the ingest closed. The run's lock
// is held.
func (self *Ingest) armTailWithLock(run *ingestRun) {
	if run.tailStop != nil {
		run.tailStop()
		run.tailStop = nil
	}
	if self.closed.Load() {
		return
	}
	run.tailStop = self.clock.AfterFunc(self.settings.TranscriptTailInterval, func() {
		self.tailTick(run)
	})
}

// One periodic tail: nothing once the run is covered.
func (self *Ingest) tailTick(run *ingestRun) {
	ctx := context.Background()
	// once the lock below is released: a transcript entry moves the run's card
	defer self.deliverCardDues(ctx, run)
	run.runLock.Lock()
	defer run.runLock.Unlock()
	defer self.saveRunWithLock(run)
	if run.state.Covered {
		return
	}
	redactor, err := self.redactor(run.network)
	if err != nil {
		return
	}
	before := run.threadAssistant
	self.tailTranscriptWithLock(ctx, run, redactor)
	if run.threadAssistant != before {
		self.reportSessionWithLock(run, "", "")
	}
	self.armTailWithLock(run)
}

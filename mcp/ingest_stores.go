//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What the capture tells the network of an attached session's own files (DESIGN-COMPUTE §37.13; D-SCRUB-8): where its
// harness keeps them, by the transcript a hook names, and whether the session is open, by its hooks and its process, so
// the person's redactions can reach a file and never while its harness holds it.
//
// A rewritten transcript keeps its lines and moves its bytes, whichever of this computer's networks its person answered
// in, so the tail trusts its offset only while the bytes before it are the ones it read, and else finds its place again
// by line. What those bytes were is kept in memory alone, as a hash: after a restart the first tail counts lines.

package mcp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"github.com/urnetwork/sidecar"
)

// A network that keeps what is known of attached harnesses' own files: *sidecar.Sidecar's is one.
type ingestStoreNetwork interface {
	NoteHarnessStoreSession(session *sidecar.HarnessStoreSession) error
}

// Tells the network of the event's session. A failure costs a redaction's reach alone, so the capture goes on.
func (self *Ingest) noteStoresWithLock(run *ingestRun, event *HookEvent) {
	stores, ok := run.network.(ingestStoreNetwork)
	if !ok || event.SessionId == "" {
		return
	}
	session := &sidecar.HarnessStoreSession{Harness: event.Harness, SessionId: event.SessionId, TranscriptPath: event.TranscriptPath,
		Processes: self.server.processes, Ended: event.Kind == HookEventSessionEnd}
	if runs, err := run.network.Runs(); err == nil {
		if file, err := runs.Get(run.runId); err == nil && file != nil {
			session.Process = sidecar.ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		}
	}
	if err := stores.NoteHarnessStoreSession(session); err != nil {
		self.log.Warningf("[ingest]a session's own files are not known: %s", err)
	}
}

// Opens the run's transcript at the place the tail left it. The run's lock is held.
func (self *Ingest) openTranscriptWithLock(run *ingestRun) (*os.File, error) {
	state := run.state
	file, err := os.Open(state.TranscriptPath)
	if err != nil {
		return nil, err
	}
	if place, err := ingestPlace(file, state.TranscriptAt, self.settings.TranscriptPlaceByteCount); err == nil && place != nil && bytes.Equal(place, run.transcriptPlace) {
		return file, nil
	}
	at, found, err := ingestLineOffset(file, state.TranscriptLine, self.settings.TranscriptSkipByteCount)
	if err != nil {
		file.Close()
		return nil, err
	}
	if !found {
		// fewer lines than were read is no rewrite of ours: the tail starts over and counts the gap
		at = state.TranscriptAt
		if info, err := file.Stat(); err == nil {
			at = max(at, info.Size()+1)
		}
	}
	if at != state.TranscriptAt {
		state.TranscriptAt = at
		run.dirty = true
	}
	return file, nil
}

// Keeps what stands before the place the tail reached in file, for the next one to compare. The run's lock is held.
func (self *Ingest) keepPlaceWithLock(run *ingestRun, file *os.File) {
	place, err := ingestPlace(file, run.state.TranscriptAt, self.settings.TranscriptPlaceByteCount)
	if err != nil {
		place = nil
	}
	run.transcriptPlace = place
}

// The hash of the byteCount bytes of file before offset, or of all of them where they are fewer; nil where byteCount is
// not positive or the file is shorter than offset.
func ingestPlace(file *os.File, offset int64, byteCount int) ([]byte, error) {
	if byteCount <= 0 {
		return nil, nil
	}
	start := max(0, offset-int64(byteCount))
	before := make([]byte, offset-start)
	if read, err := file.ReadAt(before, start); read < len(before) {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	sum := sha256.Sum256(before)
	return sum[:], nil
}

// Where line number line, from 1, starts in file, reading bufferByteCount at a time. found is false where the file has
// fewer whole lines before it.
func ingestLineOffset(file *os.File, line uint64, bufferByteCount int) (offset int64, found bool, err error) {
	if line <= 1 {
		return 0, true, nil
	}
	before := line - 1
	buffer := make([]byte, max(bufferByteCount, 1))
	for {
		read, err := file.ReadAt(buffer, offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, false, err
		}
		for at := 0; at < read; {
			next := bytes.IndexByte(buffer[at:read], '\n')
			if next < 0 {
				break
			}
			at += next + 1
			before -= 1
			if before == 0 {
				return offset + int64(at), true, nil
			}
		}
		if err != nil {
			return 0, false, nil
		}
		offset += int64(read)
	}
}

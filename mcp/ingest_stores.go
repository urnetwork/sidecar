//go:build !js && !ios && !android && !sdk_mobile_bind

// What the capture tells the network of an attached session's own files (DESIGN-COMPUTE §37.13; D-SCRUB-8): where its
// harness keeps them, by the transcript a hook names, and whether the session is open, by its hooks and its process, so
// the person's redactions can reach a file and never while its harness holds it. A rewritten transcript keeps its lines
// and moves its bytes, so the tail finds its place again by line.

package mcp

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/urnetwork/sidecar"
)

// A network that keeps what is known of attached harnesses' own files: *sidecar.Sidecar's is one.
type ingestStoreNetwork interface {
	NoteHarnessStoreSession(session *sidecar.HarnessStoreSession) error
	OpenHarnessTranscript(name string) (*os.File, uint64, error)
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
	stores, ok := run.network.(ingestStoreNetwork)
	if !ok {
		return os.Open(state.TranscriptPath)
	}
	file, revision, err := stores.OpenHarnessTranscript(state.TranscriptPath)
	if err != nil || revision == state.TranscriptRevision {
		return file, err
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
	state.TranscriptAt, state.TranscriptRevision = at, revision
	run.dirty = true
	return file, nil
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

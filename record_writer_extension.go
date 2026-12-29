//go:build ios_extension

// The forwarding role cannot sign record entries, reconcile writer streams, recover
// their journals or export a session body. Shared callers fail before any I/O.

package sidecar

import (
	"context"
	"fmt"
)

// A forwarding host opens neither the record store nor its writer.
func (self *Sidecar) Record() (*SidecarRecord, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Forwarding does not publish directory announcements or recover a run writer after a config read.
func (self *DirectoryClient) reconcileRuns() error {
	return nil
}

// No direct writer stream can be prepared.
func (self *SidecarRecord) PrepareDirectWrites(ctx context.Context) error {
	return ErrRecordStreamsUnavailable
}

// A read receipt cannot prepare a writer on this host.
func (self *recordWriter) prepareLog(ctx context.Context, logId Id) error {
	return ErrRecordStreamsUnavailable
}

// Nor is any log this host would write directly.
func (self *recordWriter) directLogsReady() bool {
	return false
}

// No receipt destination is ready for signing.
func (self *recordWriter) readyLog(logId Id) error {
	return ErrRecordStreamsUnavailable
}

// A restored writer journal cannot be settled here.
func (self *recordWriter) settleRestoredEntries(ctx context.Context, logId Id, through uint64) error {
	return ErrRecordStreamsUnavailable
}

// No writer journal is opened for recovery.
func (self *recordWriter) finishCaptureWithLock() error {
	return ErrRecordStreamsUnavailable
}

// An entry on its way to its log's queue, which this host never has.
type recordQueuedEntry struct {
	route  *recordRoute
	sealed *RecordSealedEntry
	kind   RecordKind
	rides  bool
}

// No entry is sealed or appended here.
func (self *recordWriter) appendSealed(seal func(appending *recordChainAppend, env *RecordSealEnv) ([]recordQueuedEntry, error)) error {
	return ErrRecordStreamsUnavailable
}

// No draft or spool entry can be sealed by a forwarding delegation.
func (self *recordWriter) sealRoutes(draft *recordSpoolDraft, routes *recordRoutes, captureId []byte) ([]*RecordEntryRef, error) {
	return nil, ErrRecordStreamsUnavailable
}

// The forwarding role has no session redactor, so it refuses session body exports.
func sessionExportPii(redactor *Redactor, entry *RecordReadEntry) ([]byte, int, error) {
	return nil, 0, fmt.Errorf("%w: this leg cannot hash a session body's addresses, so it exports none", ErrRecordExportArgs)
}

// A forwarding delegation has no authenticated session reader.
func sessionExportPieces(auth RecordAuthView, logId Id, entries []*RecordReadEntry, local []*RecordReadEntry) map[*RecordReadEntry]bool {
	return nil
}

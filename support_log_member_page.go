//go:build !ios_extension && !sidecar_http

// The protected member page's local support ring (DESIGN-COMPUTE §28.7). It keeps the eight field-free CACL events
// under the member's sealed network state. The host gets a writer and lifecycle only, so its support client cannot
// obtain a bundle from the page ring.

package sidecar

import (
	"errors"
	"slices"
)

// The host's write-only support log. Start attaches the unlocked network's store and Close drains the writer.
// Safe for concurrent use.
type MemberPageSupportLog struct {
	ring *SupportLog
}

// Installs the bounded buffer before the page's instance opens. It has no store or token key at this point.
func NewMemberPageSupportLog(settings *SupportSettings, clock Clock) *MemberPageSupportLog {
	if settings == nil {
		settings = DefaultSupportSettings()
	}
	ring := newSupportLog(&SupportLogArgs{Settings: settings, Clock: clock})
	ring.memberPage = true
	go ring.run()
	return &MemberPageSupportLog{ring: ring}
}

// Starts sealed writes after the page verifies its own member admission. The store has to open before any write.
func (self *MemberPageSupportLog) Start(store SidecarStore) error {
	if self == nil {
		return nil
	}
	if store == nil {
		return ErrSidecarStoreLocked
	}
	sealed, err := store.Directory(supportLogDirectoryName, supportLogDirectoryName)
	if err != nil {
		return err
	}
	return self.ring.start(sealed)
}

// Buffers a field-free member-page event without waiting on the store.
func (self *MemberPageSupportLog) Event(code SupportLogCode, fields ...SupportLogField) {
	if self != nil {
		self.ring.Event(code, fields...)
	}
}

// Drains the writer once. A ring closed before Start stays in memory.
func (self *MemberPageSupportLog) Close() {
	if self != nil {
		self.ring.Close()
	}
}

// Only the registered CACL admission and approval outcomes belong in the page ring.
func isMemberPageSupportCode(code SupportLogCode) bool {
	switch code {
	case SupportLogCodeConfigMemberPageAdmissionConfirmed, SupportLogCodeConfigMemberPageAdmissionPostPending,
		SupportLogCodeConfigMemberPageAdmissionRefused, SupportLogCodeConfigMemberPageAdmissionFailed,
		SupportLogCodeAppPageApprovalDecided, SupportLogCodeAppPageApprovalPostPending,
		SupportLogCodeAppPageApprovalRefused, SupportLogCodeAppPageApprovalFailed:
		return true
	}
	return false
}

// Loads the segment inventory, including sealing overhead in each segment's byte count.
func (self *SupportLog) readMemberPageSegments() ([]*supportLogSegment, error) {
	entries, err := self.memberPageStore.List("")
	if err != nil {
		return nil, err
	}
	var segments []*supportLogSegment
	for _, entry := range entries {
		if segment := parseSupportLogSegment(entry.Name); segment != nil {
			if entry.ByteCount < 0 {
				return nil, ErrSidecarStoreFailed
			}
			segment.byteCount = entry.ByteCount
			segments = append(segments, segment)
		}
	}
	sortSupportLogSegments(segments)
	return segments, nil
}

var errMemberPageSupportFull = errors.New("page support log reached its byte bound")

// Appends one bounded flush as an authenticated record. Evict old segments first so a failed deletion cannot let the
// ring grow. A failed append may have reached storage, so retain its possible byte count and rotate next time.
func (self *SupportLog) appendMemberPageSegment(segment *supportLogSegment, rotate bool, records []byte) error {
	addedByteCount := int64(storeLogFrameByteCount + storeLogSealedMinByteCount + len(records))
	if rotate {
		addedByteCount += int64(storeLogFixedHeaderByteCount + len(supportLogDirectoryName) + len(supportLogSegmentMagic))
	}
	if self.settings.RingMaxByteCount < addedByteCount {
		return errMemberPageSupportFull
	}
	budget := self.settings.RingMaxByteCount - addedByteCount
	for byteCount := self.byteCountWithFileLock(); budget < byteCount; {
		if len(self.segments) == 0 || self.segments[0] == segment {
			return errMemberPageSupportFull
		}
		removedByteCount := self.segments[0].byteCount
		if !self.removeOldestWithFileLock() {
			return errMemberPageSupportFull
		}
		byteCount -= removedByteCount
	}
	log, err := OpenSidecarStoreLog(self.memberPageStore, segment.name)
	if err != nil {
		return err
	}
	if rotate {
		records = slices.Concat([]byte(supportLogSegmentMagic), records)
		self.segments = append(self.segments, segment)
	}
	segment.byteCount += addedByteCount
	if err := log.Append(records); err != nil {
		segment.appendable = false
		return err
	}
	return nil
}

// Reads authenticated flushes into the existing support segment decoder. A bad sealed record invalidates the read.
func (self *SupportLog) readMemberPageSegment(name string, limit int64) ([]byte, error) {
	log, err := OpenSidecarStoreLog(self.memberPageStore, name)
	if err != nil {
		return nil, err
	}
	var content []byte
	err = log.Read(func(_ uint64, record []byte) error {
		if limit-int64(len(content)) < int64(len(record)) {
			return ErrSidecarStoreFailed
		}
		content = append(content, record...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return content, nil
}

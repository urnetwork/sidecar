//go:build !ios_extension && !sidecar_http

// The protected member page's local support ring (DESIGN-COMPUTE §28.7). It keeps the eight field-free CACL events
// under the member's sealed network state. The host and the components get a writer and lifecycle only. The Sidecar's own
// support client alone reads the ring, for the bundle of a message: the person reads it whole before it goes, and an
// agent's asks first, as on every device.

package sidecar

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"slices"
	"strings"
)

// The host's local lifecycle handle. It is kept apart from the writer installed in SidecarSettings.
// Safe for concurrent use.
type MemberPageSupportLog struct {
	ring *SupportLog
}

// The event receiver exposed to components, with no attachment, close or export methods.
type memberPageSupportWriter struct {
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

// The Event-only value a protected page installs in its Sidecar's settings.
func (self *MemberPageSupportLog) Writer() SupportLogWriter {
	return memberPageSupportWriter{ring: self.ring}
}

// Buffers a field-free member-page event without waiting on the store.
func (self memberPageSupportWriter) Event(code SupportLogCode, fields ...SupportLogField) {
	self.ring.Event(code, fields...)
}

// Captures the currently open keychain without I/O. Call the returned function only after the same page channel
// passes its standing checks. The captured keychain will never be resolved again by network name.
func (self *MemberPageSupportLog) PrepareAttach(store SidecarStore) func() {
	if self == nil {
		return nil
	}
	sealed, ok := store.(*sealedStore)
	if !ok || sealed == nil || sealed.instance == nil || sealed.networkId == nil {
		return nil
	}
	sealed.instance.stateLock.Lock()
	verifiedKeychain := sealed.instance.networkIdKeychains[*sealed.networkId]
	sealed.instance.stateLock.Unlock()
	if verifiedKeychain == nil {
		return nil
	}
	return func() {
		self.ring.stateLock.Lock()
		defer self.ring.stateLock.Unlock()
		if self.ring.closed || self.ring.memberPageAttachKeychain != nil {
			return
		}
		self.ring.memberPageAttachKeychain = verifiedKeychain
		select {
		case self.ring.flushSignal <- struct{}{}:
		default:
		}
	}
}

// Drains the writer once, with a final attachment attempt if the page already verified its channel.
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

// An attachment can stay deferred longer than the retention window. Keep the in-memory frames at or after the
// cutoff without re-encoding or sorting them. A page's clock can move backward between events.
func keepFreshMemberPageEvents(pending []byte, cutoff int64) []byte {
	fresh := pending[:0]
	for len(pending) != 0 {
		bodyBytes, lengthBytes := binary.Uvarint(pending)
		if lengthBytes <= 0 || len(pending)-lengthBytes < crc32.Size ||
			uint64(len(pending)-lengthBytes-crc32.Size) < bodyBytes {
			break
		}
		bodyEnd := lengthBytes + int(bodyBytes)
		frameEnd := bodyEnd + crc32.Size
		timestamp, timestampBytes := binary.Uvarint(pending[lengthBytes:bodyEnd])
		if timestampBytes > 0 && cutoff <= int64(timestamp) {
			fresh = append(fresh, pending[:frameEnd]...)
		}
		pending = pending[frameEnd:]
	}
	return fresh
}

// The existing writer owns attachment and its retry cadence. An explicit close may make one more attempt before
// flushing queued events. The attached keychain's close fences all writes and removals across replacement.
func (self *SupportLog) attachMemberPageWithFileLock(closing bool) {
	verifiedKeychain := func() *keychain {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed && !closing {
			return nil
		}
		return self.memberPageAttachKeychain
	}()
	if verifiedKeychain == nil || !closing && self.clock.Now().Before(self.memberPageAttachAfter) {
		return
	}
	segments, err := readMemberPageSegments(verifiedKeychain)
	if err != nil {
		self.memberPageAttachAfter = self.clock.Now().Add(self.settings.FlushInterval)
		return
	}
	self.memberPageKeychain = verifiedKeychain
	self.segments = segments
	self.started = true
}

// Loads the verified keychain's segment inventory, retaining the actual sealed sizes.
func readMemberPageSegments(verifiedKeychain *keychain) ([]*supportLogSegment, error) {
	verifiedKeychain.commitLock.RLock()
	defer verifiedKeychain.commitLock.RUnlock()
	if err := verifiedKeychain.requireOpen(); err != nil {
		return nil, err
	}
	// A timer retry is maintenance and does not count as use for keychain auto-lock.
	prefix := networkFilePath(verifiedKeychain.networkId, supportLogDirectoryName) + "/"
	entries, err := verifiedKeychain.instance.backend.List(prefix)
	if err != nil {
		return nil, err
	}
	var segments []*supportLogSegment
	for _, entry := range entries {
		name, inRing := strings.CutPrefix(entry.Name, prefix)
		if !inRing {
			continue
		}
		if segment := parseSupportLogSegment(name); segment != nil {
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

// Deletes only this ring's oldest segment, fenced against replacing its captured enrollment. Like inventory,
// expiry cleanup is independent of user activity and does not extend the lifetime of an open keychain.
func (self *SupportLog) removeMemberPageSegment(name string) error {
	verifiedKeychain := self.memberPageKeychain
	verifiedKeychain.commitLock.RLock()
	defer verifiedKeychain.commitLock.RUnlock()
	if err := verifiedKeychain.requireOpen(); err != nil {
		return err
	}
	path := networkFilePath(verifiedKeychain.networkId, supportLogDirectoryName+"/"+name)
	backend := verifiedKeychain.instance.backend
	if err := backend.Remove(path); err != nil {
		return err
	}
	return backend.SyncDirectory(path)
}

var errMemberPageSupportFull = errors.New("page support log reached its byte bound")

// Appends one bounded flush as an authenticated record. Evict old segments first so a failed deletion cannot let the
// ring grow. A failed append may have reached storage, so retain its possible byte count and rotate next time.
func (self *SupportLog) appendMemberPageSegment(segment *supportLogSegment, rotate bool, records []byte) error {
	if rotate {
		records = slices.Concat([]byte(supportLogSegmentMagic), records)
	}
	if StoreLogRecordMaxByteCount < len(records) {
		return ErrStoreLogRecordTooLarge
	}
	addedByteCount := int64(storeLogFrameByteCount + storeLogSealedMinByteCount + len(records))
	if rotate {
		addedByteCount += int64(storeLogFixedHeaderByteCount + len(supportLogDirectoryName))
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
	if rotate {
		self.segments = append(self.segments, segment)
	}
	segment.byteCount += addedByteCount
	self.memberPageKeychain.instance.touch()
	if err := self.memberPageKeychain.appendLog(supportLogDirectoryName, supportLogDirectoryName+"/"+segment.name, records); err != nil {
		segment.appendable = false
		return err
	}
	return nil
}

// Reads authenticated flushes into the existing support segment decoder. A bad sealed record invalidates the read.
func (self *SupportLog) readMemberPageSegment(name string, limit int64) ([]byte, error) {
	verifiedKeychain := self.memberPageKeychain
	verifiedKeychain.commitLock.RLock()
	defer verifiedKeychain.commitLock.RUnlock()
	if err := verifiedKeychain.requireOpen(); err != nil {
		return nil, err
	}
	var content []byte
	_, err := verifiedKeychain.readLog(supportLogDirectoryName, supportLogDirectoryName+"/"+name, true, func(_ uint64, record []byte) error {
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

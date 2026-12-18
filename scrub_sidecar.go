//go:build !ios_extension && !sidecar_http

// A Sidecar's redaction list (DESIGN-COMPUTE §37.6; D-SCRUB-2): one a network, kept in this device's sealed store
// under redaction/ (NewRedactionListLocalStore), attached to the spool's redactor so every seal goes by it, and read
// by the Harness's live check before every model call (scrub_live.go). It applies only where this sidecar is the
// person's own: a tagged sidecar, which holds no person's key, redacts every match, as §16.7 had it (§37.5's tagged
// row), and a sidecar whose config state is not known yet reads as the person's, as listenersSidecarTagged does.

package sidecar

import "context"

// The list's directory and its class in the sealed store. Format values.
const (
	redactionDirectoryName = "redaction"
	redactionStoreClass    = "redaction"
)

// This network's redaction list, made at first use. ErrSidecarStoreLocked before enrollment.
func (self *Sidecar) Redactions() (*RedactionList, error) {
	networkId := self.knownNetworkId()
	if self.instance == nil || networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	self.records.forNetworkWithLock(*networkId)
	return self.redactionsWithLock()
}

// The list, made where there is none, and attached to the spool's redactor where a spool is.
func (self *Sidecar) redactionsWithLock() (*RedactionList, error) {
	if self.records.redactions == nil {
		if self.records.networkId == nil {
			return nil, ErrSidecarStoreLocked
		}
		networkId := *self.records.networkId
		settings := DefaultScrubSettings()
		if self.settings.Ingest != nil && self.settings.Ingest.Scrub != nil {
			settings = self.settings.Ingest.Scrub
		}
		list, err := NewRedactionList(&RedactionListArgs{
			Store: NewRedactionListLocalStore(func() (SidecarStore, error) {
				if current := self.knownNetworkId(); current == nil || *current != networkId {
					return nil, ErrSidecarStoreLocked
				}
				return (&sealedStore{instance: self.instance, networkId: &networkId}).Directory(redactionDirectoryName, redactionStoreClass)
			}),
			Settings: settings,
			Clock:    self.settings.ClockOrReal(),
		})
		if err != nil {
			return nil, err
		}
		list.askChanged = self.records.redactionWakeWithLock()
		self.records.redactions = list
	}
	if self.records.spool != nil {
		self.records.spool.Redactor().SetList(self.records.redactions, self.RedactionsPersonal)
	}
	return self.records.redactions, nil
}

// Attaches the list to a spool Sidecar.Spool just made. A list that cannot be made leaves the spool's redactor
// redacting every match, failing closed.
func (self *Sidecar) attachRedactionsWithLock() {
	if _, err := self.redactionsWithLock(); err != nil && self.log != nil {
		self.log.Warningf("[redaction]the list is off, so every match is redacted: %v", err)
	}
}

// Whether this sidecar is the person's own, so their list applies: false only where its standing config tags it.
func (self *Sidecar) RedactionsPersonal() bool {
	return !listenersSidecarTagged(self)
}

// The list where it applies to this sidecar now, else nil: what the Harness's live check reads at each call.
func (self *Sidecar) activeRedactions() *RedactionList {
	if !self.RedactionsPersonal() {
		return nil
	}
	list, err := self.Redactions()
	if err != nil {
		return nil
	}
	return list
}

// Counts only bodies already held here and readable by this device. The
// list alone remains usable before a vault has been bound or unlocked.
func (self *Sidecar) PreviewRedaction(ctx context.Context, value []byte) (*RedactionPreview, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	preview, err := list.Preview(value)
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return preview, ctx.Err()
	}
	auth := record.writer.auth()
	route, err := recordVaultRoute(auth, record.writer.sidecarId)
	if err != nil || !auth.Reads(route.logId, record.writer.sidecarId) {
		return preview, ctx.Err()
	}
	err = preview.scanHistory(ctx, value, list.Settings(), func(ctx context.Context, from int, limit int) ([]*RecordReadEntry, int, error) {
		return record.reader.EntriesPage(ctx, route.logId, from, limit)
	})
	if err != nil {
		return nil, err
	}
	if !record.writer.auth().Reads(route.logId, record.writer.sidecarId) {
		return nil, ErrRecordNotReader
	}
	return preview, nil
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A Sidecar's attached harnesses' own files (scrub_stores.go), on the desktops and servers a harness runs on. Only the
// person's app or terminal reaches the ones that name or change a file (scrub_daemon.go, the sdk's SidecarRedactions):
// no MCP tool and no agent tool does.

package sidecar

import (
	"context"
	"os"
)

// This network's stores, made at first use. ErrSidecarStoreLocked before enrollment.
func (self *Sidecar) harnessStores() (*redactionStores, error) {
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	if self.records.stores == nil || self.records.stores.list != list {
		if self.records.redactions != list {
			// the network changed between the two locks
			return nil, ErrSidecarStoreLocked
		}
		networkId := *self.records.networkId
		ctx := self.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		stores, err := newRedactionStores(redactionStoresArgs{
			settings: list.Settings().Stores,
			clock:    self.settings.ClockOrReal(),
			log:      self.log,
			store: func() (SidecarStore, error) {
				if current := self.knownNetworkId(); current == nil || *current != networkId {
					return nil, ErrSidecarStoreLocked
				}
				return (&sealedStore{instance: self.instance, networkId: &networkId}).Directory(redactionDirectoryName, redactionStoreClass)
			},
			list: list,
			ctx:  ctx,
		})
		if err != nil {
			return nil, err
		}
		self.records.stores = stores
	}
	return self.records.stores, nil
}

// The files attached harnesses keep themselves that hold a value of the entries named, each entry one the person
// redacted; what they accepted before and still waits is tried first. Nothing else is written.
func (self *Sidecar) RedactionStores(ctx context.Context, entryIds []string) (*RedactionStoresView, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	stores, err := self.harnessStores()
	if err != nil {
		return nil, err
	}
	return stores.find(ctx, entryIds, stores.settings.SearchTimeout)
}

// The person's answer for the stores the newest RedactionStores or redaction offered: each named is rewritten in place
// with the entries' markers, or waits until its harness lets go of it. The caller has checked that this is the person's
// own act.
func (self *Sidecar) RedactStores(ctx context.Context, entryIds []string, storeIds []string) (*RedactionStoresView, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	stores, err := self.harnessStores()
	if err != nil {
		return nil, err
	}
	return stores.accept(ctx, entryIds, storeIds)
}

// What a redaction's own answer says of the harnesses' files, nil where nothing was redacted or no harness is known.
func (self *Sidecar) decidedStores(ctx context.Context, entryIds []string) *RedactionStoresView {
	if len(entryIds) == 0 {
		return nil
	}
	stores, err := self.harnessStores()
	if err != nil {
		return nil
	}
	view, err := stores.find(ctx, entryIds, stores.settings.DecideTimeout)
	if err != nil {
		// no Stores at all: the caller looks again, and is never told that nothing holds it
		return &RedactionStoresView{}
	}
	if len(view.Stores) == 0 && len(view.Unsearched) == 0 && view.Checked {
		return nil
	}
	return view
}

// What the person had redacted in the harnesses' files, for the list's view.
func (self *Sidecar) acceptedStores() ([]*RedactionStore, error) {
	stores, err := self.harnessStores()
	if err != nil {
		return nil, err
	}
	return stores.accepted()
}

// Goes on, once the store is open after a start, with what the person accepted before it: no hook may come again. Cheap
// where it was done.
func (self *Sidecar) resumeHarnessStores() {
	if !self.RedactionsPersonal() {
		return
	}
	if stores, err := self.harnessStores(); err == nil {
		stores.resume()
	}
}

// Notes where an attached session's harness keeps its files and whether the session is open, from its hook. Nothing is
// noted on a tagged sidecar, which holds no person's list.
func (self *Sidecar) NoteHarnessStoreSession(session *HarnessStoreSession) error {
	if !self.RedactionsPersonal() {
		return nil
	}
	stores, err := self.harnessStores()
	if err != nil {
		return err
	}
	return stores.note(session)
}

// Opens a session's transcript for the capture, with its revision: a changed one says that its bytes moved, its lines
// did not.
func (self *Sidecar) OpenHarnessTranscript(name string) (*os.File, uint64, error) {
	stores, err := self.harnessStores()
	if err != nil {
		file, openErr := os.Open(name)
		return file, 0, openErr
	}
	return stores.openTranscript(name)
}

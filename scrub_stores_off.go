//go:build !ios_extension && !sidecar_http && (js || ios || android || sdk_mobile_bind)

// No harness attaches on a phone or in a browser, so there is no file of one to search or rewrite (scrub_stores.go).

package sidecar

import "context"

// No harness's file is on this device.
func (self *Sidecar) RedactionStores(ctx context.Context, entryIds []string) (*RedactionStoresView, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	return &RedactionStoresView{Stores: []*RedactionStore{}, Checked: true}, nil
}

// No store was offered here.
func (self *Sidecar) RedactStores(ctx context.Context, entryIds []string, storeIds []string) (*RedactionStoresView, error) {
	return nil, ErrRedactionStoresUnavailable
}

// Nothing to say of files this device has none of.
func (self *Sidecar) decidedStores(ctx context.Context, entryIds []string) *RedactionStoresView {
	return nil
}

// Nothing was accepted here.
func (self *Sidecar) acceptedStores() ([]*RedactionStore, error) {
	return nil, nil
}

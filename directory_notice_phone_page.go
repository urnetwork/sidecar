//go:build !ios_extension && !sidecar_http && sidecar_page

// A browser's Worker is no phone that a hint wakes, so ur.io's page, which runs the directory's whole client, and the
// extension's Worker build without a phone's part (directory_notice_phone.go): a client here never has one.

package sidecar

import (
	"context"
)

// Whether this client has a phone part: never in a browser.
func (self *DirectoryClient) hasPhoneNotices() bool {
	return false
}

// Nothing: no phone part keeps the request.
func (self *DirectoryAccessRequests) notePhoneFiled(ctx context.Context, filed *DirectoryRequestFiled) {
}

// Nothing: no phone part settled a request.
func (self *DirectoryAccessRequests) phoneReceived(received map[Id]bool) {
}

// Nothing: no phone part leases for the workers a view shows.
func (self *DirectoryClient) notePhoneView(view *DirectoryView) {
}

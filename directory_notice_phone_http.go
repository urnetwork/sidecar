//go:build !ios_extension && sidecar_http

// The extension's Worker reads the directory and writes nothing there (directory_client_http.go), and no hint wakes it, so
// it has no phone's part either (directory_notice_phone.go).

package sidecar

import (
	"context"
)

// Whether this client has a phone part: never in this Worker.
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

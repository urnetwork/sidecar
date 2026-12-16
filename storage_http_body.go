//go:build !ios_extension

// The storage server's opt-in dispatch observer and the bounded EVS and GKM body reads it connects (STORAGE-814 T52's
// bounded holder observation). It wraps no body, changes no read result, inspects no content and infers nothing of
// whether the request succeeded. It lives in the root, which the engines import, since §4.4 lets the root import only
// protocol and protocol/bridge of this repository; the forwarding extension holds no storage server, so it stays off
// that leg. Every field of a dispatch token is guarded by its stateLock.
package sidecar

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"sync"
)

// The context key a dispatch token travels under.
type storageBodyKey struct{}

// Each handler invocation owns one token. The body is net/http's original pointer. Context copies made by the storage
// service retain the token.
type storageBodyDispatch struct {
	stateLock  sync.Mutex
	body       io.ReadCloser
	transfer   io.ReadCloser
	underlying *io.ReadCloser
	length     int64
	accepted   func()
}

// Attaches the current body identity until the handler returns. The caller defers the returned cleanup when non-nil.
// Only pointer identity is meaningful, and comparing to a pointer is safe for replacement bodies whose own dynamic
// type is not comparable.
func StorageBodyObserve(request *http.Request, accepted func()) (*http.Request, func()) {
	body := reflect.ValueOf(request.Body)
	if request.ContentLength <= 0 || body.Kind() != reflect.Pointer || body.IsNil() {
		return request, nil
	}
	d := &storageBodyDispatch{body: request.Body, length: request.ContentLength, accepted: accepted}
	return request.WithContext(context.WithValue(request.Context(), storageBodyKey{}, d)), d.end
}

// Records the one EVS transfer wrapper at its construction. Keep its exact reader slot for an identity check. Never
// call an arbitrary Unwrap method or read from that slot instead of the transfer wrapper.
func StorageBodyObserveTransfer(request *http.Request, underlying *io.ReadCloser) {
	d, _ := request.Context().Value(storageBodyKey{}).(*storageBodyDispatch)
	if d == nil {
		return
	}
	wrapper := reflect.ValueOf(request.Body)
	if underlying == nil || wrapper.Kind() != reflect.Pointer || wrapper.IsNil() {
		return
	}
	d.stateLock.Lock()
	defer d.stateLock.Unlock()
	if d.body == nil || d.transfer != nil || d.body != *underlying || d.length != request.ContentLength {
		return
	}
	d.transfer, d.underlying = request.Body, underlying
}

// Drops every reference the token holds. The caller holds stateLock.
func (self *storageBodyDispatch) clear() {
	self.body, self.transfer, self.underlying, self.accepted = nil, nil, nil, nil
}

// The handler returned: the token observes nothing more.
func (self *storageBodyDispatch) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.clear()
}

// The callback only offers a completed interval to a bounded local channel. Serialize it with expiry and release the
// body even if that channel is full.
func (self *storageBodyDispatch) accept() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if offer := self.accepted; offer != nil {
		self.clear()
		offer()
	}
}

// Preserves the engines' max+1 read and partial error results. The optional callback is for the engine's success path
// before its reply. It cannot be recovered from a supplied byte count, Body.Close or an unrelated wrapper.
func StorageBodyReadBounded(request *http.Request, maxByteCount int64) ([]byte, error, func()) {
	source := request.Body
	data, err := io.ReadAll(io.LimitReader(source, maxByteCount+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxByteCount {
		return data, err, nil
	}
	d, _ := request.Context().Value(storageBodyKey{}).(*storageBodyDispatch)
	if d == nil {
		return data, err, nil
	}
	d.stateLock.Lock()
	defer d.stateLock.Unlock()
	expected := d.body
	if d.transfer != nil {
		if d.body != *d.underlying {
			return data, err, nil
		}
		expected = d.transfer
	}
	if expected == nil || expected != source || expected != request.Body ||
		d.length != request.ContentLength || d.length != int64(len(data)) {
		return data, err, nil
	}
	return data, err, d.accept
}

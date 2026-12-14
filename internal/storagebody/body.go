// Package storagebody connects the storage server's opt-in dispatch observer
// to the existing bounded EVS and GKM body reads. It does not wrap a body,
// change a read result, inspect content, or infer that the request succeeded.
package storagebody

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"sync"
)

type key struct{}

// Each handler invocation owns one token. The body is net/http's original
// pointer. Context copies made by the storage service retain the token.
type dispatch struct {
	lock       sync.Mutex
	body       io.ReadCloser
	transfer   io.ReadCloser
	underlying *io.ReadCloser
	length     int64
	accepted   func()
}

// Observe attaches the current body identity until the handler returns.
// The caller defers the returned cleanup when non-nil. Only pointer identity
// is meaningful, and comparing to a pointer is safe for replacement bodies
// whose own dynamic type is not comparable.
func Observe(request *http.Request, accepted func()) (*http.Request, func()) {
	body := reflect.ValueOf(request.Body)
	if request.ContentLength <= 0 || body.Kind() != reflect.Pointer || body.IsNil() {
		return request, nil
	}
	d := &dispatch{body: request.Body, length: request.ContentLength, accepted: accepted}
	return request.WithContext(context.WithValue(request.Context(), key{}, d)), d.end
}

// ObserveTransfer records the one EVS transfer wrapper at its construction.
// Keep its exact reader slot for an identity check. Never call an arbitrary
// Unwrap method or read from that slot instead of the transfer wrapper.
func ObserveTransfer(request *http.Request, underlying *io.ReadCloser) {
	d, _ := request.Context().Value(key{}).(*dispatch)
	if d == nil {
		return
	}
	wrapper := reflect.ValueOf(request.Body)
	if underlying == nil || wrapper.Kind() != reflect.Pointer || wrapper.IsNil() {
		return
	}
	d.lock.Lock()
	defer d.lock.Unlock()
	if d.body == nil || d.transfer != nil || d.body != *underlying || d.length != request.ContentLength {
		return
	}
	d.transfer, d.underlying = request.Body, underlying
}

func (self *dispatch) clear() {
	self.body, self.transfer, self.underlying, self.accepted = nil, nil, nil, nil
}

func (self *dispatch) end() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.clear()
}

// The callback only offers a completed interval to a bounded local channel.
// Serialize it with expiry and release the body even if that channel is full.
func (self *dispatch) accept() {
	self.lock.Lock()
	defer self.lock.Unlock()
	if offer := self.accepted; offer != nil {
		self.clear()
		offer()
	}
}

// ReadBounded preserves the engines' max+1 read and partial error results.
// The optional callback is for the engine's success path before its reply.
// It cannot be recovered from a supplied byte count, Body.Close or an unrelated wrapper.
func ReadBounded(request *http.Request, maxByteCount int64) ([]byte, error, func()) {
	source := request.Body
	data, err := io.ReadAll(io.LimitReader(source, maxByteCount+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxByteCount {
		return data, err, nil
	}
	d, _ := request.Context().Value(key{}).(*dispatch)
	if d == nil {
		return data, err, nil
	}
	d.lock.Lock()
	defer d.lock.Unlock()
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

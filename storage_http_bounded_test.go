//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Real net/http dispatch over the existing in-process holder fixture. These
// streams have no verified carrier. The timing evidence alone supplies no count.
package sidecar

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/internal/storagebody"
)

const testStorageBoundedLast = "POST /last HTTP/1.1\r\nHost: evs-store.invalid\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello"

// A context copy retains the dispatch. Read-ahead, application completion
// and the loss of the final Idle event must leave two distinct intervals.
func TestStorageHttpRequestBoundedDispatch(t *testing.T) {
	steps := []string{testStorageRequestPost, testStorageBoundedLast}
	i := 0
	intervals := testStorageRequestServeResults(t, strings.Join(steps, ""), false, 2, 2,
		func(r *http.Request, results <-chan storageHttpRequestInterval) {
			if len(results) != i {
				t.Errorf("dispatch %d started with %d intervals", i, len(results))
			}
			original := r.Body
			peer, _ := StoragePeerOf(r.Context())
			r = r.WithContext(WithStoragePeer(r.Context(), peer))
			data, err, accept := storagebody.ReadBounded(r, int64(5+i))
			if err != nil || string(data) != steps[i][len(steps[i])-5:] || r.Body != original || accept == nil {
				t.Errorf("dispatch %d read %q, %v, callback %t", i, data, err, accept != nil)
				return
			}
			if len(results) != i {
				t.Error("raw body read alone supplied evidence")
			}
			accept()
			accept()
			i++
			if len(results) != i {
				t.Errorf("before reply got %d intervals, want %d", len(results), i)
			}
		})
	if i != 2 || len(intervals) != 2 {
		t.Fatalf("accepted %d, got %d intervals", i, len(intervals))
	}
	offset := uint64(2)
	for index, interval := range intervals {
		end := offset + uint64(len(steps[index]))
		if interval.ordinal != uint64(index+1) || !interval.boundedBody || interval.beforeHandler ||
			interval.start.offset != offset || interval.end.offset != end || interval.start.owner != intervals[0].start.owner ||
			interval.end.owner != interval.start.owner || interval.bytes() != nil {
			t.Fatalf("unexpected interval %d", index)
		}
		offset = end
	}
}

// The body wrapper is deliberately a value with a noncomparable field.
type testStorageBodyWrapper struct {
	io.ReadCloser
	buffer []byte
}

// A wrapper, an earlier partial read or the max+1 overrun leaves the
// original StateIdle fallback intact. A callback saved past handler return
// must not publish the next same-length body on that connection.
func TestStorageHttpRequestBoundedFallback(t *testing.T) {
	var expired func()
	i := 0
	wire := strings.Repeat(testStorageRequestPost, 4) + testStorageBoundedLast
	intervals := testStorageRequestServeResults(t, wire, false, 5, 5,
		func(r *http.Request, results <-chan storageHttpRequestInterval) {
			if len(results) != i {
				t.Errorf("dispatch %d began with %d intervals", i, len(results))
			}
			bound := int64(5)
			want := "\r\n\r\nx"
			switch i {
			case 0:
				r.Body = testStorageBodyWrapper{ReadCloser: r.Body}
			case 1:
				var prefix [1]byte
				if _, err := io.ReadFull(r.Body, prefix[:]); err != nil {
					t.Error(err)
				}
				want = want[1:]
			case 2:
				bound--
			case 4:
				want = "hello"
				if expired == nil {
					t.Error("missing previous dispatch callback")
				} else {
					expired()
				}
			}
			data, err, accept := storagebody.ReadBounded(r, bound)
			if err != nil || string(data) != want || (accept != nil) != (i >= 3) {
				t.Errorf("dispatch %d read %q, %v, callback %t", i, data, err, accept != nil)
			}
			if i == 3 {
				expired = accept
			}
			if len(results) != i {
				t.Errorf("unconfirmed read produced an early interval for dispatch %d", i)
			}
			i++
		})
	if i != 5 || len(intervals) != 4 {
		t.Fatalf("got %d handlers and %d idle intervals", i, len(intervals))
	}
	for index, interval := range intervals {
		if interval.ordinal != uint64(index+1) || interval.boundedBody || interval.beforeHandler || interval.bytes() != nil {
			t.Fatalf("unexpected idle interval %d", index)
		}
	}
}

// A full result channel drops an offer. Freeing space before Idle must
// neither replay that offer nor consume the next dispatch's ordinal.
func TestStorageHttpRequestBoundedCapacity(t *testing.T) {
	wire := testStorageRequestGet + testStorageRequestPost + testStorageRequestLast
	intervals := testStorageRequestServeResults(t, wire, false, 3, 1,
		func(r *http.Request, results <-chan storageHttpRequestInterval) {
			if r.URL.Path != "/b" {
				return
			}
			_, err, accept := storagebody.ReadBounded(r, 5)
			if err != nil || accept == nil {
				t.Errorf("read body: %v, callback %t", err, accept != nil)
				return
			}
			accept()
			select {
			case first := <-results:
				if first.ordinal != 1 || !first.beforeHandler {
					t.Error("lost the first interval")
				}
			default:
				t.Error("missing first interval")
			}
			accept()
		})
	if len(intervals) != 1 || intervals[0].ordinal != 3 || !intervals[0].beforeHandler || intervals[0].boundedBody {
		t.Fatalf("unexpected intervals after saturation: %d", len(intervals))
	}
}

// A local reader can return all expected bytes together with an error.
// Preserve that error and decline any completion callback.
type testStorageReadFailure struct {
	io.ReadCloser
}

func (self *testStorageReadFailure) Read(p []byte) (int, error) {
	n, err := self.ReadCloser.Read(p)
	if n > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestStorageHttpRequestBoundedError(t *testing.T) {
	r := testStorageRequestParsed(t, testStorageBoundedLast)
	r.Body = &testStorageReadFailure{ReadCloser: r.Body}
	r, end := storagebody.Observe(r, func() { t.Error("failed read accepted") })
	if end == nil {
		t.Fatal("missing dispatch")
	}
	defer end()
	data, err, accept := storagebody.ReadBounded(r, 5)
	if err != io.ErrUnexpectedEOF || string(data) != "hello" || accept != nil {
		t.Fatalf("read %q, %v, callback %t", data, err, accept != nil)
	}
}

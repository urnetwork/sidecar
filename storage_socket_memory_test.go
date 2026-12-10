//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// evs/store's working set (§11.15's 4 MiB; owner decisions 814 and 815; storage-socket's memory row): 64 MiB down and
// 64 MiB up through NewStorageTransport and an HTTP/1.1 serving loop over StoreOpen kind 1 streams, measured in a
// child process by sidecartest/heapprobe, the heap's growth held under 4 MiB. The transport buffers nothing of a body
// beyond net/http's own windows, so neither direction grows with what it carries.

package sidecar_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

const storageSocketMemoryByteCount = 64 * 1024 * 1024

// A listener of the streams a test's dial hands over, each past its StoreOpen header.
type storageSocketPipeListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func (self *storageSocketPipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

func (self *storageSocketPipeListener) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

func (self *storageSocketPipeListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "evs-store", Net: "unix"}
}

// A reader of count zero bytes that holds no buffer of its own.
type storageSocketZeros struct {
	left int64
}

func (self *storageSocketZeros) Read(b []byte) (int, error) {
	if self.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(b))
	if self.left < n {
		n = self.left
	}
	clear(b[:n])
	self.left -= n
	return int(n), nil
}

func TestStorageSocketWorkingSet(t *testing.T) {
	listener := &storageSocketPipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodPut:
			if _, err := io.Copy(io.Discard, request.Body); err != nil {
				t.Error(err)
			}
		default:
			if _, err := io.Copy(w, &storageSocketZeros{left: storageSocketMemoryByteCount}); err != nil {
				t.Error(err)
			}
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	dial := func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		dialerEnd, holderEnd := net.Pipe()
		go func() {
			if _, err := sidecar.ReadStoreOpen(holderEnd); err != nil {
				holderEnd.Close()
				return
			}
			select {
			case listener.conns <- holderEnd:
			case <-listener.closed:
				holderEnd.Close()
			}
		}()
		if err := sidecar.WriteStoreOpenHeader(dialerEnd, kind); err != nil {
			return nil, err
		}
		return dialerEnd, nil
	}
	transport, err := sidecar.NewStorageTransport(&sidecar.StorageTransportArgs{Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	heapprobe.Run(t, "evs/store 64 MiB each way", func() {
		response, err := client.Get(sidecar.StorageServiceUrl + "/evs/v1/blob")
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil || n != storageSocketMemoryByteCount {
			t.Fatalf("down %d, %v", n, err)
		}
		request, err := http.NewRequest(http.MethodPut, sidecar.StorageServiceUrl+"/evs/v1/blob", &storageSocketZeros{left: storageSocketMemoryByteCount})
		if err != nil {
			t.Fatal(err)
		}
		response, err = client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}, 4*1024*1024)
	listener.Close()
}

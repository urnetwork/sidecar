//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The StoreOpen stream (storage_stream.go): its header's version and kinds, a reset of any other, the transport's
//
// Under sidecar_testhooks, as storage_service_ext_test.go, whose service fixture these share.
// streams kept alive and bounded, and a hints stream ending when its dialer closes it.

package sidecar_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageStreamHeaderKinds(t *testing.T) {
	for _, kind := range []protocol.StoreOpenKind{protocol.StoreOpenKind_STORE_OPEN_HTTP, protocol.StoreOpenKind_STORE_OPEN_HINTS} {
		header := sidecar.StoreOpenHeader(kind)
		if header[0] != 1 || header[1] != byte(kind) {
			t.Fatalf("%v's header: %v", kind, header)
		}
		got, err := sidecar.ReadStoreOpen(bytes.NewReader(header[:]))
		if err != nil || got != kind {
			t.Fatalf("%v read back as %v, %v", kind, got, err)
		}
	}
	for _, header := range [][2]byte{{0, 1}, {2, 1}, {1, 0}, {1, 3}, {1, 255}} {
		if _, err := sidecar.ParseStoreOpen(header); !errors.Is(err, sidecar.ErrStoreOpenInvalid) {
			t.Fatalf("%v: %v", header, err)
		}
	}
	if _, err := sidecar.ReadStoreOpen(bytes.NewReader([]byte{1})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a short header: %v", err)
	}
}

// A stream whose header is another version is closed unanswered; one of kind 1 serves request after request on one
// stream.
func TestStorageStreamResetsAnUnknownHeaderAndKeepsHttpAlive(t *testing.T) {
	world := newStorageServiceTestWorld()
	service := world.open(t, &storageServiceTestEngines{})
	peer := world.ownPeer()
	conn, err := service.DialStream(t.Context(), peer, protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range 3 {
		if _, err := io.WriteString(conn, "GET /evs/v1/x HTTP/1.1\r\nHost: evs-store.invalid\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		var reply [512]byte
		n, err := conn.Read(reply[:])
		if err != nil || !bytes.HasPrefix(reply[:n], []byte("HTTP/1.1 200")) {
			t.Fatalf("a request on a kept stream: %q, %v", reply[:n], err)
		}
	}

	// the server's own end, as evs/store hands one over, with a header of version 2
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- service.ServeStream(t.Context(), server, peer) }()
	if _, err := client.Write([]byte{2, 1}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, sidecar.ErrStoreOpenInvalid) {
		t.Fatalf("version 2: %v", err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("a reset stream stayed open")
	}
}

// A hints stream's serving ends once its dialer closes it, and the service closes with none left.
func TestStorageStreamHintsEndWithTheDialer(t *testing.T) {
	world := newStorageServiceTestWorld()
	service, err := sidecar.OpenStorageService(world.args(&storageServiceTestEngines{}))
	if err != nil {
		t.Fatal(err)
	}
	peer := world.ownPeer()
	conn, err := service.DialStream(t.Context(), peer, protocol.StoreOpenKind_STORE_OPEN_HINTS)
	if err != nil {
		t.Fatal(err)
	}
	reader := sidecar.NewStorageHintReader(conn, 64*1024)
	if frame, err := reader.Next(); err != nil || frame.Reset == nil {
		t.Fatalf("the reset: %v, %v", frame, err)
	}
	conn.Close()
	// Close waits for every stream it served; a stream left serving would hold it
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := (&http.Client{Transport: service.Transport(peer)}).Get(sidecar.StorageServiceUrl + "/evs/v1/x"); err == nil {
		t.Fatal("a request after close")
	}
}

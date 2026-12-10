//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// An island's own segment upload and read through its service (§11.13.1's socket row, §11.15's 4 MiB working set,
// §22.5's heap probe; owner decisions 814 and 815; STORAGE-HANDOFF §5.1 item 8): the island's sidecar, in process,
// opens kind 1 streams with DialStream through the service's Transport, and a segment of 64 MiB goes up as one PUT and
// comes back as one GET, through the service's http.Server, its route and peer checks, an engine's handler and the store's
// segment cluster on this system's disk. Each is measured by sidecartest/heapprobe in a stopped-world child and holds
// under the bound; each has a buffering variant, the handler holding the request's or the object's whole body, which the
// same probe must fail (storage_backend_workingset_ext_test.go's twin rule).
//
// The engine here is the test's: it streams a segment PUT into the host's segment cluster with PutStream and a GET out
// of Get, as evs's segment routes do, so what is measured is the service's stream path and the store beneath it.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"runtime"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

const storageWorkingSetSha256Header = "X-Segment-Sha256"

// An engine that serves one segment route over the host's segment cluster, streaming, or holding each body whole when
// buffered.
type storageWorkingSetEngine struct {
	host     *sidecar.ServiceHost
	buffered bool
}

func (self *storageWorkingSetEngine) Ready() bool { return true }
func (self *storageWorkingSetEngine) Drain()      {}
func (self *storageWorkingSetEngine) Close()      {}

func (self *storageWorkingSetEngine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /evs/v1/seg/{name}", func(w http.ResponseWriter, request *http.Request) {
		sum, err := hex.DecodeString(request.Header.Get(storageWorkingSetSha256Header))
		if err != nil {
			http.Error(w, "sha256", http.StatusBadRequest)
			return
		}
		segments, err := self.host.Blobs.SegmentCluster()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		var body io.Reader = request.Body
		if self.buffered {
			held, err := io.ReadAll(request.Body)
			if err != nil {
				http.Error(w, "body", http.StatusBadRequest)
				return
			}
			heapprobe.Sample()
			body = bytes.NewReader(held)
		}
		if _, err := segments.PutStream(request.Context(), "seg/"+request.PathValue("name"), body, request.ContentLength, sum); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /evs/v1/seg/{name}", func(w http.ResponseWriter, request *http.Request) {
		segments, err := self.host.Blobs.SegmentCluster()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		object, err := segments.Get(request.Context(), "seg/"+request.PathValue("name"))
		if err != nil {
			http.NotFound(w, request)
			return
		}
		defer object.Body.Close()
		if self.buffered {
			held, err := io.ReadAll(object.Body)
			if err != nil {
				return
			}
			heapprobe.Sample()
			_, _ = w.Write(held)
			return
		}
		_, _ = io.CopyBuffer(w, object.Body, make([]byte, storageWorkingSetChunkByteCount))
	})
	return mux
}

// A service over a store on this system's disk, closed with the test, and an http.Client for the island's own sidecar
// over its DialStream streams.
func openStorageWorkingSetService(t *testing.T, buffered bool) *http.Client {
	t.Helper()
	storageFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.Id(connect.NewId())
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: networkId,
		Fs:        storageFs,
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return &storageWorkingSetEngine{host: host, buffered: buffered}, &storageWorkingSetEngine{host: host, buffered: buffered}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	peer := &sidecar.StoragePeer{
		NetworkId: networkId, ClientId: sidecar.Id(connect.NewId()), SidecarId: sidecar.Id(connect.NewId()), InProcess: true,
	}
	transport := service.Transport(peer)
	t.Cleanup(func() {
		if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	})
	return &http.Client{Transport: transport}
}

const storageWorkingSetSegmentPath = "/evs/v1/seg/0198c2d4e5f60718293a4b5c6d7e8f90"

// Uploads the 64 MiB segment as one streamed PUT.
func uploadStorageWorkingSetSegment(t *testing.T, client *http.Client, sum []byte) {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPut, sidecar.StorageServiceUrl+storageWorkingSetSegmentPath, newStorageWorkingSetBody())
	if err != nil {
		t.Error(err)
		return
	}
	request.ContentLength = storageWorkingSetBodyByteCount
	request.Header.Set(storageWorkingSetSha256Header, hex.EncodeToString(sum))
	response, err := client.Do(request)
	if err != nil {
		t.Error(err)
		return
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("the upload answered %d", response.StatusCode)
	}
}

// An island's segment upload of 64 MiB through DialStream holds under 4 MiB; its buffered variant's handler holds the
// request's body whole.
func TestStorageStreamSegmentUploadWorkingSet(t *testing.T) {
	client := openStorageWorkingSetService(t, storageWorkingSetVariant() == storageWorkingSetBuffered)
	sum := storageWorkingSetBodySha256(t)
	// a first request opens the stream, so the measure starts from a connection already held
	if response, err := client.Get(sidecar.StorageServiceUrl + storageWorkingSetSegmentPath); err != nil {
		t.Fatal(err)
	} else {
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	heapprobe.Run(t, "segment upload", func() {
		uploadStorageWorkingSetSegment(t, client, sum)
	}, storageWorkingSetLimit)
}

func TestStorageStreamSegmentUploadWorkingSetBufferedFails(t *testing.T) {
	storageWorkingSetExpectBufferedFails(t, "TestStorageStreamSegmentUploadWorkingSet")
}

// An island's segment read of 64 MiB through DialStream holds under 4 MiB; its buffered variant's handler holds the
// object whole.
func TestStorageStreamSegmentReadWorkingSet(t *testing.T) {
	client := openStorageWorkingSetService(t, storageWorkingSetVariant() == storageWorkingSetBuffered)
	sum := storageWorkingSetBodySha256(t)
	uploadStorageWorkingSetSegment(t, client, sum)
	if t.Failed() {
		return
	}
	heapprobe.Run(t, "segment read", func() {
		response, err := client.Get(sidecar.StorageServiceUrl + storageWorkingSetSegmentPath)
		if err != nil {
			t.Error(err)
			return
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("the read answered %d", response.StatusCode)
			return
		}
		if read := storageWorkingSetDrain(t, response.Body, false); string(read) != string(sum) {
			t.Error("the read gave other bytes")
		}
	}, storageWorkingSetLimit)
	runtime.KeepAlive(client)
}

func TestStorageStreamSegmentReadWorkingSetBufferedFails(t *testing.T) {
	storageWorkingSetExpectBufferedFails(t, "TestStorageStreamSegmentReadWorkingSet")
}

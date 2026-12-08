//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The island's handle (storage_current.go; FS-128's island cases): every endpoint is the device's own service in
// process, peer-authenticated with no token; nothing it sends carries Authorization; the log is the service's own
// sequencer; and an 8 MiB segment PUT and a 32 MiB read go through the in-process transport. The working-set probe of
// these paths is storage-memory-probes' (after the Blobs commit).
package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Bytes i of a large body, made as they are read.
type storageCurrentTestBody struct {
	left int64
	at   byte
}

func (self *storageCurrentTestBody) Read(buffer []byte) (int, error) {
	if self.left <= 0 {
		return 0, io.EOF
	}
	n := len(buffer)
	if int64(n) > self.left {
		n = int(self.left)
	}
	for i := range n {
		buffer[i] = self.at
		self.at = self.at*31 + 7
	}
	self.left -= int64(n)
	return n, nil
}

func storageCurrentTestSum(byteCount int64) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = io.Copy(hash, &storageCurrentTestBody{left: byteCount})
	var sum [sha256.Size]byte
	copy(sum[:], hash.Sum(nil))
	return sum
}

func TestStorageCurrentIslandHandleIsTheOwnServiceWithNoToken(t *testing.T) {
	world := newStorageServiceTestWorld()
	service := world.open(t, &storageServiceTestEngines{})
	peer := world.ownPeer()
	holderId := peer.SidecarId
	handle := sidecar.NewStorageInProcessStoreHandle(sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId}, service, peer)
	if handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	for name, endpoint := range map[string]sidecar.StorageEndpoint{"evs": handle.Evs(), "gkm": handle.Gkm(), "log": handle.Log()} {
		if !endpoint.PeerAuthenticated || endpoint.Token != nil || endpoint.ForgetToken != nil || endpoint.GrantedToken != nil ||
			endpoint.Url != sidecar.StorageServiceUrl || endpoint.Transport == nil {
			t.Fatalf("%s: %+v", name, endpoint)
		}
	}
	client := &http.Client{Transport: handle.Evs().Transport}
	for _, path := range []string{"/evs/v1/other", "/gkm/other"} {
		code, reply := storageServiceTestDo(t, client, http.MethodGet, path, nil, nil)
		if code != http.StatusOK || !strings.Contains(reply, `auth=""`) {
			t.Fatalf("%s: %d %s", path, code, reply)
		}
	}
	// the log is the service's own sequencer: an empty store answers as its routes do, never as api
	logClient, err := handle.LogClient()
	if err != nil {
		t.Fatal(err)
	}
	if projection, err := logClient.ReadConfigProjection(t.Context(), 0); err != nil || len(projection.Entries) != 0 || projection.Tip != nil ||
		len(projection.SignedGenesis) != 0 {
		t.Fatalf("an empty store's log: %+v, %v", projection, err)
	}
}

// An 8 MiB segment PUT and a 32 MiB read through the in-process transport, each byte as sent.
func TestStorageCurrentIslandMovesLargeBodiesInProcess(t *testing.T) {
	world := newStorageServiceTestWorld()
	service := world.open(t, &storageServiceTestEngines{})
	peer := world.ownPeer()
	handle := sidecar.NewStorageInProcessStoreHandle(sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland}, service, peer)
	transport := handle.Evs().Transport
	for version, byteCount := range map[int]int64{1: 8 << 20, 2: 32 << 20} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, sidecar.StorageServiceUrl+"/evs/v1/push?v="+string(rune('0'+version)),
			&storageCurrentTestBody{left: byteCount})
		if err != nil {
			t.Fatal(err)
		}
		request.ContentLength = byteCount
		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("PUT of %d bytes: %d", byteCount, response.StatusCode)
		}
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, sidecar.StorageServiceUrl+"/evs/v1/read?v=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, response.Body)
	want := storageCurrentTestSum(32 << 20)
	if err != nil || n != 32<<20 || !bytes.Equal(hash.Sum(nil), want[:]) {
		t.Fatalf("the 32 MiB read: %d bytes, %v", n, err)
	}
}

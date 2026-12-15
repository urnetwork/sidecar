//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

// The storage service's support events (QD-1693; DESIGN-COMPUTE §28.7): OpenStorageService hands the process's support
// log, SidecarSettings.SupportLog, to its store's backend, a tuning's backend settings included, and what the backend
// writes there names no path, key or error's text. The canary driver opens a second store, whose directory name carries
// a canary id's bytes, under a state directory named for the corpus, and pushes canary keys and bodies through the
// service's own transport onto a disk whose sync fails with a canary error.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
)

func init() {
	registerSupportLogCanaryDriver("storage_service", testStorageServiceSupportLogCanary)
}

// Through the service: a clean open is quiet, a second opener of the held store records its failed open, a reopen whose
// notes no longer cover the store records its full scan, and a push whose directory does not sync records the failed
// sync. The bundle names each event without a field.
func TestStorageServiceSupportLog(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	testStorageServiceSupportLogCanary(t, log)
	document := testSupportLogBundle(t, log, nil).Document
	var events []string
	for _, event := range document.Events {
		if event.Component == "storage" {
			events = append(events, event.Code+" "+event.Severity)
			if len(event.Fields) != 0 {
				t.Errorf("%s has fields %v", event.Code, event.Fields)
			}
		}
	}
	want := []string{"open_failed failed", "full_recovery_scan info", "directory_sync_failed failed"}
	if !slices.Equal(events, want) {
		t.Errorf("storage events %q, want %q", events, want)
	}
	if refused := testSupportLogEvents(document, "support_log.field_refused"); len(refused) != 0 {
		t.Errorf("the service passed undeclared fields: %v", refused)
	}
}

// Drives OpenStorageService, as a Sidecar opens its store, and pushes through its in-process transport.
func testStorageServiceSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	networkId := Id(testSupportLogCanaryIds[0])
	// a second store's directory is <network_id>-<g8>, g8 the hex of a canary id's first 8 bytes
	genesisSha256 := bytes.Repeat(testSupportLogCanaryIds[1], 2)
	disk, err := NewStorageOsFs(filepath.Join(t.TempDir(), "CANARY-state-directory", "store"))
	if err != nil {
		t.Fatal(err)
	}
	var failSyncs atomic.Bool
	syncError := &fs.PathError{Op: "sync", Path: testSupportLogCanaryStrings[2], Err: errors.New(testSupportLogCanaryStrings[8])}
	storageFs := &storageSupportTestFs{
		StorageFs: disk,
		syncDirectory: func(string) error {
			if failSyncs.Load() {
				return syncError
			}
			return nil
		},
	}
	open := func(tuning *StorageServiceTuning) (*StorageService, error) {
		return OpenStorageService(&StorageServiceArgs{
			NetworkId:     networkId,
			GenesisSha256: genesisSha256,
			Fs:            storageFs,
			Engines:       storageServiceSupportTestEngines,
			SupportLog:    log,
			Tuning:        tuning,
		})
	}
	peer := &StoragePeer{NetworkId: networkId, ClientId: Id(testSupportLogCanaryIds[2]), InProcess: true}
	push := func(service *StorageService, key string, body string) int {
		t.Helper()
		client := &http.Client{Transport: service.Transport(peer)}
		defer client.CloseIdleConnections()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPut,
			StorageServiceUrl+"/evs/v1/support?key="+url.QueryEscape(key), bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}

	first, err := open(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	if code := push(first, "seg/CANARY-object-key-billing-audit", testSupportLogCanaryStrings[0]); code != http.StatusNoContent {
		t.Fatalf("a push answered %d", code)
	}
	if second, err := open(nil); !errors.Is(err, ErrStorageHeld) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("a second opener of the held store: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// A changed slot size invalidates the notes' layout and forces a full scan, the tuning's backend settings keeping
	// the support log the args name.
	tuning := DefaultStorageServiceTuning()
	tuning.Backend = DefaultStorageBackendSettings()
	tuning.Backend.IntentSlotByteCount *= 2
	reopened, err := open(tuning)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	failSyncs.Store(true)
	if code := push(reopened, "seg/CANARY-second-key", testSupportLogCanaryStrings[12]); code != http.StatusServiceUnavailable {
		t.Fatalf("a push whose directory did not sync answered %d", code)
	}
	if err := reopened.Backend().Failure(); !errors.Is(err, syncError) {
		t.Errorf("the store's failure is %v, want %v", err, syncError)
	}
}

// An engine over the host the service filled: PUT /evs/v1/support?key= writes its body under key in the store's
// metadata cluster, answering 204, or 503 with no body when the store refuses it. Its gkm twin serves the same.
type storageServiceSupportTestEngine struct {
	host *ServiceHost
}

func storageServiceSupportTestEngines(host *ServiceHost) (HttpEngine, HttpEngine, error) {
	return &storageServiceSupportTestEngine{host: host}, &storageServiceSupportTestEngine{host: host}, nil
}

func (self *storageServiceSupportTestEngine) Ready() bool { return true }
func (self *storageServiceSupportTestEngine) Drain()      {}
func (self *storageServiceSupportTestEngine) Close()      {}

func (self *storageServiceSupportTestEngine) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPut || request.URL.Path != "/evs/v1/support" {
			http.NotFound(w, request)
			return
		}
		body, err := io.ReadAll(request.Body)
		if err == nil {
			var cluster BlobCluster
			cluster, err = self.host.Blobs.FirstCluster()
			if err == nil {
				_, err = cluster.PutIfNoneMatch(request.Context(), request.URL.Query().Get("key"), body, nil)
			}
		}
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

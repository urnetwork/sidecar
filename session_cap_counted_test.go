//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

// Exercise the receiving status reader and holder together without a listener.
package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A capped holder needs one affirmative count marker from the same sample as the size.
func TestCommunitySessionCapStatusRecount(t *testing.T) {
	backend := &StorageBackend{byteCount: 7}
	disk := &StorageDiskSpace{ByteCount: 8192, FreeByteCount: 4096}
	store := &storageStatusRecountStore{StorageBackend: backend, disk: disk}
	settings := DefaultSidecarStorageSettings()
	settings.ReserveByteCount = 1024
	limits := DefaultStorageCapSettings()
	limits.CapByteCount = 0
	limits.ReserveByteCount = settings.ReserveByteCount
	storageCap, err := NewStorageCap(&StorageCapArgs{Store: store, Settings: limits})
	if err != nil {
		t.Fatal(err)
	}
	service := &StorageService{backend: backend, cap: storageCap, settings: settings}
	const marker = "X-Urnetwork-Store-Counted"
	var replace []string
	endpoint := StorageEndpoint{Url: StorageServiceUrl, PeerAuthenticated: true}
	endpoint.Transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.String() != StorageServiceUrl+StorageStatusRoute ||
			request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
			t.Fatal("unexpected holder request")
		}
		reply := httptest.NewRecorder()
		service.serveStatus(reply, request.WithContext(WithStoragePeer(request.Context(), &StoragePeer{InProcess: true})))
		response := reply.Result()
		if replace != nil {
			response.Header[marker] = replace
		}
		return response, nil
	})
	read := func() (*SessionStoreStatus, error) {
		return SessionStoreStatusOf(t.Context(), endpoint, nil, nil)
	}
	if status, err := read(); err != nil || status == nil || status.StoreCounted || status.CapBytes != 0 ||
		status.DiskBytes != disk.ByteCount || status.FreeBytes != disk.FreeByteCount {
		t.Fatalf("uncapped disk before recount got %+v, %v", status, err)
	}
	storageCap.SetCap(80)
	store.sampled = false
	store.recount = func() {
		backend.stateLock.Lock()
		defer backend.stateLock.Unlock()
		backend.byteCount, backend.isCounted = 73, true
	}
	if status, err := read(); status != nil || !errors.Is(err, ErrSessionStoreCounting) {
		t.Fatalf("partial count got %+v, %v", status, err)
	}
	if status, err := read(); err != nil || status == nil || !status.StoreCounted || status.CapBytes != 80 || status.StoreBytes != 73 {
		t.Fatalf("complete count got %+v, %v", status, err)
	}
	for _, replace = range [][]string{{}, {"0"}, {"1", "1"}, {"1, 1"}, {" 1"}} {
		if status, err := read(); status != nil || !errors.Is(err, ErrSessionStoreCounting) {
			t.Fatalf("markers %q got %+v, %v", replace, status, err)
		}
	}
}

// Refuse a non-holder endpoint before credentials or transport can be used.
func TestCommunitySessionCapStatusEndpoint(t *testing.T) {
	transport := evsTestRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent a request to a non-holder endpoint")
		return nil, nil
	})
	for _, endpoint := range []StorageEndpoint{
		{Url: StorageServiceUrl, Transport: transport},
		{Url: StorageServiceUrl, PeerAuthenticated: true},
		{Url: "https://evs.example.invalid", PeerAuthenticated: true, Transport: transport},
		{Url: StorageServiceUrl, PeerAuthenticated: true, Transport: transport,
			Token: func(context.Context, string, []string) (string, error) {
				t.Fatal("requested a service token")
				return "", nil
			}},
		{Url: StorageServiceUrl, PeerAuthenticated: true, Transport: transport,
			GrantedToken: func(context.Context, string, []string) (string, []string, error) {
				t.Fatal("requested a granted token")
				return "", nil, nil
			}},
		{Url: StorageServiceUrl, PeerAuthenticated: true, Transport: transport,
			ForgetToken: func(string, []string) { t.Fatal("forgot a token") }},
	} {
		if status, err := SessionStoreStatusOf(t.Context(), endpoint, nil, nil); status != nil || !errors.Is(err, ErrSessionStoreHosted) {
			t.Fatalf("non-holder endpoint got %+v, %v", status, err)
		}
	}
}

//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"weak"
)

func TestStorageJoinListStreamsSignedPages(t *testing.T) {
	fixture := newTestSocketListenersSource(t, NewId())
	query := fixture.storeQuery()
	holder, island, offline, local := fixture.newListener(t), fixture.newListener(t), fixture.newListener(t), fixture.newListener(t)
	missing, late := fixture.newListener(t), fixture.newListener(t)
	correct, other := sha256.Sum256([]byte("original Genesis")), sha256.Sum256([]byte("later Genesis"))
	binding := fixture.records[holder.sidecarId]
	binding.Bindings = [][]byte{[]byte{1}, binding.Binding}
	binding.Binding = bytes.Repeat([]byte{2}, DefaultSidecarIdentityBindingSettings().MaxByteCount+1)
	delete(fixture.records, missing.sidecarId)

	oversized := holder.entry(t, query, SocketStoreAppModeNetwork, nil)
	oversized.StoreGenesis = bytes.Repeat([]byte{1}, sha256.Size+1)
	draining := offline.entry(t, query, SocketStoreAppModeNetwork, correct[:])
	draining.Draining = true
	first, err := json.Marshal(&SocketListenersResult{
		Listeners: []*SocketListenersEntry{
			oversized,
			holder.entry(t, query, SocketStoreAppModeNetwork, correct[:]),
			island.entry(t, query, SocketStoreAppModeIsland, correct[:]),
			missing.entry(t, query, SocketStoreAppModeNetwork, correct[:]),
		},
		Cursor: "two",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(&SocketListenersResult{
		Listeners: []*SocketListenersEntry{
			holder.entry(t, query, SocketStoreAppModeNetwork, other[:]),
			island.entry(t, query, SocketStoreAppModeNetwork, other[:]),
			draining,
			local.entry(t, query, SocketStoreAppModeNetwork, correct[:]),
			missing.entry(t, query, SocketStoreAppModeNetwork, other[:]),
		},
		Cursor: "three",
	})
	if err != nil {
		t.Fatal(err)
	}
	lateEntry, err := json.Marshal(late.entry(t, query, SocketStoreAppModeNetwork, correct[:]))
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]string{
		"":      strings.TrimSuffix(string(first), "}") + `,"extra":"` + strings.Repeat("x", 2*blobChunkByteCount) + `"}`,
		"two":   string(second),
		"three": `{"listeners":[` + string(lateEntry) + "]",
	}
	var cursors []string
	lookups := map[Id]int{}
	next := &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if request.URL.Path == "/socket/listeners" {
			if request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+testSocketsToken(1) {
				t.Fatalf("list request: %s %s", request.Method, request.Header.Get("Authorization"))
			}
			var args SocketListenersArgs
			if err := json.Unmarshal(body, &args); err != nil || args.Name != SocketStoreName || len(args.NameToken) != 0 {
				t.Fatalf("list args %s: %v", body, err)
			}
			cursors = append(cursors, args.Cursor)
			return syntheticResponse(request, http.StatusOK, pages[args.Cursor], nil), nil
		}
		id, err := ParseId(strings.TrimPrefix(request.URL.Path, "/sidecar/identity/"))
		if err != nil || request.Method != http.MethodGet || request.Header.Get("Authorization") != "Bearer "+testByJwt {
			t.Fatalf("identity request: %s %s: %v", request.Method, request.URL.Path, err)
		}
		lookups[id]++
		record := fixture.records[id]
		if record == nil {
			return syntheticResponse(request, http.StatusNotFound, "", nil), nil
		}
		reply, err := json.Marshal(&sidecarIdentityReply{
			SidecarId: &id, IdentityPublicKey: record.IdentityPublicKey, IdentityAlg: record.IdentityAlg,
			Status: record.Status, Binding: record.Binding, Bindings: record.Bindings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return syntheticResponse(request, http.StatusOK, string(reply), nil), nil
	}}
	api, _ := newTestSocketsApi(t, next)
	store := newTestMemoryStore()
	cache := &storageJoinListCache{}
	defer cache.close()
	settings := DefaultSidecarSocketListenersSettings()
	discover := func() *storageJoinListing {
		t.Helper()
		listing, err := cache.discover(t.Context(), api, query, store, nil, settings, local.sidecarId, fixture.now)
		if err != nil || listing == nil {
			t.Fatalf("listing: %+v, %v", listing, err)
		}
		return listing
	}
	listing := discover()
	if listing.networkEntries != 2 || listing.islandEntries != 1 || len(listing.entries) != 1 || listing.entries[holder.sidecarId].genesis != correct {
		t.Fatalf("selection: %+v", listing)
	}
	if !slices.Equal(cursors, []string{"", "two", "three"}) || len(lookups) != 5 || lookups[late.sidecarId] != 0 {
		t.Fatalf("cursors %q, lookups %+v", cursors, lookups)
	}
	for id, count := range lookups {
		if count != 1 {
			t.Errorf("%s identity read %d times", id, count)
		}
	}
	selected := listing.entries[holder.sidecarId]
	entry, err := selected.listener()
	if err != nil || entry.SidecarId != holder.sidecarId || entry.AppMode != SocketStoreAppModeNetwork || !bytes.Equal(entry.StoreGenesis, correct[:]) ||
		!bytes.Equal(entry.IdentityPublicKey, holder.identityKey.PublicKey()) {
		t.Fatalf("key for holder log verification: %+v, %v", entry, err)
	}

	// A successful read lasts until the original lookup's expiry. Failures stay
	// local to one scan. A cache hit immediately before expiry must not renew it.
	binding.Status = "revoked"
	fixture.nowTime = fixture.nowTime.Add(settings.IdentityKeepTimeout - time.Nanosecond)
	if again := discover(); len(again.entries) != 1 || lookups[holder.sidecarId] != 1 || lookups[missing.sidecarId] != 2 {
		t.Fatalf("before expiry: %+v, lookups %+v", again, lookups)
	}
	fixture.nowTime = fixture.nowTime.Add(time.Nanosecond)
	if expired := discover(); len(expired.entries) != 0 || lookups[holder.sidecarId] != 2 {
		t.Fatalf("at expiry: %+v, lookups %+v", expired, lookups)
	}
	if entry, err := selected.listener(); entry != nil || !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("expired scratch supplied a holder key: %+v, %v", entry, err)
	}
	binding.Status = "active"
	query.networkId = NewId()
	if otherNetwork := discover(); len(otherNetwork.entries) != 0 || lookups[holder.sidecarId] != 3 {
		t.Fatalf("after switching networks: %+v, lookups %+v", otherNetwork, lookups)
	}
	query.networkId = fixture.networkId
	settings.IdentityKeepTimeout = 0
	settings.IdentityMaxCount = 1
	if entry, err := discover().entries[holder.sidecarId].listener(); err != nil || !bytes.Equal(entry.IdentityPublicKey, holder.identityKey.PublicKey()) {
		t.Fatalf("zero lifetime within the scan: %+v, %v", entry, err)
	}
	if len(cache.kept) != settings.IdentityMaxCount {
		t.Fatalf("retained %d identities, limit %d", len(cache.kept), settings.IdentityMaxCount)
	}
	cache.expire(fixture.now())
	if files, err := store.List(""); err != nil || len(files) != 0 {
		t.Fatalf("scratch retained %+v: %v", files, err)
	}
}

func TestStorageJoinListReapsBetweenPassesOnSocketClock(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.owner)
	sidecar := device.sidecar
	fixture := newTestSocketListenersSource(t, world.net.networkId)
	first, second := fixture.newListener(t), fixture.newListener(t)
	query := fixture.storeQuery()
	entries := []*SocketListenersEntry{first.entry(t, query, SocketStoreAppModeIsland, storageJoinTestGenesis(world.net))}
	api, _ := newTestSocketsApi(t, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		var reply any
		if request.URL.Path == "/socket/listeners" {
			reply = &SocketListenersResult{Listeners: entries}
		} else {
			id, err := ParseId(strings.TrimPrefix(request.URL.Path, "/sidecar/identity/"))
			if err != nil || fixture.records[id] == nil {
				t.Fatalf("unexpected identity lookup: %s", request.URL.Path)
			}
			fixture.identityCalls[id]++
			record := fixture.records[id]
			reply = &sidecarIdentityReply{
				SidecarId: &id, IdentityPublicKey: record.IdentityPublicKey, IdentityAlg: record.IdentityAlg,
				Status: record.Status, Binding: record.Binding,
			}
		}
		raw, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		return syntheticResponse(request, http.StatusOK, string(raw), nil), nil
	}})
	hostClock, socketClock := newHarnessTestClock(), newHarnessTestClock()
	hostClock.Advance(time.Hour)
	sidecar.clock = hostClock
	settings := DefaultSidecarSocketListenersSettings()
	settings.IdentityKeepTimeout = time.Minute
	socket := &SocketComponent{
		networkId: world.net.networkId, settings: &SidecarSocketSettings{Listeners: settings}, clock: socketClock,
		registrar: &socketRegistrar{state: &socketRegistrarState{}}, generation: &socketGeneration{sidecarApi: api},
	}
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{socket}}
	sidecar.setStorageJoinList(nil)
	cache := &sidecar.storageJoin().listIdentities
	defer cache.close()
	if status := device.pass(); status.IslandEntries != 1 || socketClock.TimerCount() != 1 {
		t.Fatalf("first scan: %+v, %d socket timers", status, socketClock.TimerCount())
	}
	a := cache.kept[first.sidecarId].checked
	socketClock.Advance(time.Minute / 2)
	entries = append(entries, second.entry(t, query, SocketStoreAppModeIsland, storageJoinTestGenesis(world.net)))
	if status := device.pass(); status.IslandEntries != 2 || fixture.identityCalls[first.sidecarId] != 1 {
		t.Fatalf("second scan: %+v, calls %+v", status, fixture.identityCalls)
	}
	b := cache.kept[second.sidecarId].checked
	if a == nil || b == nil || a.closed.Load() || b.closed.Load() || socketClock.TimerCount() != 1 {
		t.Fatal("the host clock expired a socket identity or the scan armed multiple timers")
	}
	// No further join passes. The first deadline re-arms cleanup for the second.
	socketClock.Advance(time.Minute / 2)
	if !a.closed.Load() || b.closed.Load() || len(cache.kept) != 1 || socketClock.TimerCount() != 1 {
		t.Fatal("the first expiry did not release only the older identity")
	}
	socketClock.Advance(time.Minute / 2)
	if !b.closed.Load() || len(cache.kept) != 0 || socketClock.TimerCount() != 0 {
		t.Fatal("the last expiry left a checked identity or a timer behind")
	}
	if status := device.pass(); status.IslandEntries != 2 || fixture.identityCalls[first.sidecarId] != 2 || fixture.identityCalls[second.sidecarId] != 2 {
		t.Fatal("a later scan reused an expired identity")
	}
	held := cache.kept[first.sidecarId].checked
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	sidecar.storageJoinPass(t.Context())
	if held == nil || !held.closed.Load() || len(cache.kept) != 0 || socketClock.TimerCount() != 0 {
		t.Fatal("leaving Community retained a checked identity or a timer")
	}
}

func TestStorageJoinListExpiryLeavesSocketClockFreeDuringAPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := newHarnessTestClock()
		socket := &SocketComponent{clock: clock}
		defer runtime.KeepAlive(socket)
		join := &storageJoin{}
		first, second := BlobOf([]byte("first")), BlobOf([]byte("second"))
		cache := &join.listIdentities
		cache.component = weak.Make(socket)
		cache.kept = map[Id]storageJoinListIdentity{
			{1}: {checked: first, until: clock.Now().Add(time.Minute)},
			{2}: {checked: second, until: clock.Now().Add(2 * time.Minute)},
		}

		// A timer removed from the clock just as a pass starts cannot be
		// stopped. Its callback must let the clock drive the pass's I/O.
		join.passLock.Lock()
		join.armListIdentityExpiry()
		progress := false
		clock.AfterFunc(time.Minute, func() { progress = true })
		clock.Advance(time.Minute)
		borrowed := !first.closed.Load() && !second.closed.Load()
		cache.stopTimer()
		join.armListIdentityExpiry()
		join.passLock.Unlock()
		synctest.Wait()
		if !progress || !borrowed || !first.closed.Load() || second.closed.Load() || clock.TimerCount() != 1 {
			t.Fatal("the expired callback blocked the pass, closed a borrowed key or rearmed a stale timer")
		}

		// The second alarm can also arrive before the lock is released
		// with no newer pass to invalidate it. That cleanup must still run.
		join.passLock.Lock()
		clock.Advance(time.Minute)
		borrowed = !second.closed.Load()
		join.passLock.Unlock()
		synctest.Wait()
		if !borrowed || !second.closed.Load() || len(cache.kept) != 0 || cache.stopExpiry != nil || clock.TimerCount() != 0 {
			t.Fatal("the current callback closed a borrowed key or failed to reap it after the pass")
		}
	})
}

// A held identity with a future expiry, for passes that must leave discovery
// without waiting for the normal timeout or another successful list.
func keepTestStorageJoinIdentity(sidecar *Sidecar, socket *SocketComponent) *Blob {
	cache := &sidecar.storageJoin().listIdentities
	cache.component = weak.Make(socket)
	checked := BlobOf([]byte("checked identity"))
	cache.kept = map[Id]storageJoinListIdentity{
		NewId(): {checked: checked, until: socket.clock.Now().Add(time.Hour)},
	}
	return checked
}

func TestStorageJoinListFirstRefusalAndReplyLimit(t *testing.T) {
	fixture := newTestSocketListenersSource(t, NewId())
	query := fixture.storeQuery()
	cache := &storageJoinListCache{}
	defer cache.close()
	store := newTestMemoryStore()
	api, _ := newTestSocketsApi(t, answerWith(http.StatusOK, `{"listeners":[],"error":{"code":"unavailable","retry_after_ms":17}}`))
	if listing, err := cache.discover(t.Context(), api, query, store, nil, nil, Id{}, fixture.now); listing != nil || !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("refusal: %+v, %v", listing, err)
	}
	api, _ = newTestSocketsApi(t, answerWith(http.StatusOK, `{"listeners":[],"extra":"`+strings.Repeat("x", 1024)+`"}`))
	api.settings.ApiResponseByteCount = 512
	if listing, err := cache.discover(t.Context(), api, query, store, nil, nil, Id{}, fixture.now); listing != nil || !errors.Is(err, ErrSidecarApiReply) {
		t.Fatalf("byte limit: %+v, %v", listing, err)
	}
	if files, err := store.List(""); err != nil || len(files) != 0 {
		t.Fatalf("scratch retained %+v: %v", files, err)
	}
}

func TestStorageJoinListRefusesAmbiguousFields(t *testing.T) {
	for _, reply := range []string{
		`{"listeners":[{"serving":true}],"listeners":[{}]}`,
		`{"listeners":null,"LiStEnErs":[]}`,
		`{"listeners":[],"li\u017fteners":[]}`,
		`{"listeners":[],"error":{"code":"unavailable"},"ERROR":null}`,
		`{"listeners":[{"draining":true,"drain\u0069ng":false}]}`,
		`{"listeners":[{"claim":[1,2],"CLAIM":"AQI="}]}`,
		`{"listeners":[{"claim":[256]}]}`,
		`{"listeners":[{"version":- 1}]}`,
	} {
		if page, err := readStorageJoinListenerPage(BlobOf([]byte(reply)), DefaultSocketFormatSettings()); page != nil || !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("accepted %s: %+v, %v", reply, page, err)
		}
	}
	fixture := newTestSocketListenersSource(t, NewId())
	holder := fixture.newListener(t)
	record := fixture.records[holder.sidecarId]
	reply, err := json.Marshal(&sidecarIdentityReply{
		IdentityPublicKey: record.IdentityPublicKey, IdentityAlg: record.IdentityAlg,
		Status: "active", Binding: record.Binding, Bindings: [][]byte{record.Binding},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"BINDINGS":[]`, `"status":"active"`, `"bind\u0069ng":null`} {
		raw := strings.TrimSuffix(string(reply), "}") + "," + field + "}"
		checked, err := readStorageJoinListIdentity(BlobOf([]byte(raw)), newTestMemoryStore(), fixture.networkId, holder.sidecarId)
		if checked != nil || !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("accepted repeated identity field %s: %v", field, err)
		}
	}
}

func TestStorageJoinListPublicJSONForms(t *testing.T) {
	// A UTF-8 label, an escaped name, octets including JSON null, signed int
	// versions and ignored extension fields all pass the ordinary route.
	reply := []byte(`{"unknown":1,"unknown":{},"curSor":"é\u2603","li\u0073teners":[{
		"version":-1,"protocol":"é\u2603","alpn":[null,"a"],"app_mode":"network",
		"claim":[0,1,null,255],"store_genesis":[1,2,3],"serving":true
	}]}`)
	var ordinary SocketListenersResult
	if err := json.Unmarshal(reply, &ordinary); err != nil {
		t.Fatal(err)
	}
	format := DefaultSocketFormatSettings()
	page, err := readStorageJoinListenerPage(BlobOf(reply), format)
	if err != nil || page.cursor != ordinary.Cursor {
		t.Fatalf("page: %+v, %v", page, err)
	}
	count := 0
	err = visitStorageJoinListenerPage(page, format, func(entry *SocketListenersEntry) error {
		want := ordinary.Listeners[0]
		if entry.Protocol != want.Protocol || entry.AppMode != want.AppMode || entry.Serving != want.Serving ||
			!bytes.Equal(entry.Claim, want.Claim) || !bytes.Equal(entry.StoreGenesis, want.StoreGenesis) {
			t.Fatalf("decoded %+v, want %+v", entry, want)
		}
		count++
		return nil
	})
	if err != nil || count != 1 {
		t.Fatalf("visited %d: %v", count, err)
	}
}

func TestStorageJoinListIndexDeduplicatesAcrossRuns(t *testing.T) {
	store := newTestMemoryStore()
	index := newStorageJoinListIndex(store)
	defer index.close()
	first, later := sha256.Sum256([]byte("first Genesis")), sha256.Sum256([]byte("later Genesis"))
	holder := NewId()
	for i := range 3*storageJoinListRunCount + 1 {
		var id Id
		binary.BigEndian.PutUint64(id[8:], uint64(i+1))
		row := storageJoinListingRow(NewId(), SocketStoreAppModeIsland, nil, false, uint64(i))
		row.clientId = id
		switch i {
		case 0:
			row = storageJoinListingRow(holder, SocketStoreAppModeNetwork, first[:], true, 0)
			row.clientId[15] = 2
		case 1:
			row = storageJoinListingRow(holder, SocketStoreAppModeNetwork, later[:], true, 1)
			row.clientId[15] = 1
		case 2 * storageJoinListRunCount:
			row = storageJoinListingRow(holder, SocketStoreAppModeNetwork, later[:], true, uint64(i))
			row.clientId[15] = 2
		}
		if err := index.add(row); err != nil {
			t.Fatal(err)
		}
	}
	listing := newStorageJoinListing()
	if err := index.visit(func(row storageJoinListRow) { listing.offer(Id{}, row, nil) }); err != nil {
		t.Fatal(err)
	}
	if len(listing.entries) != 1 || listing.entries[holder].genesis != first || listing.networkEntries != 2 || listing.islandEntries != 3*storageJoinListRunCount-2 {
		t.Fatalf("merged selection: %+v", listing)
	}
	if files, err := store.List(""); err != nil || len(files) != 0 {
		t.Fatalf("scratch retained %+v: %v", files, err)
	}
}

// Discovery and the ordinary verifier must agree on a complete signed binding.
// A discarded oversized entry cannot consume the following valid generation.
func TestStorageJoinListBindingLimitMatchesVerifier(t *testing.T) {
	fixture := newTestSocketListenersSource(t, NewId())
	listener := fixture.newListener(t)
	record := fixture.records[listener.sidecarId]
	limit := DefaultSidecarIdentityBindingSettings().MaxByteCount
	if _, err := VerifySidecarIdentityBinding(record.Binding); err != nil || len(record.Binding) > limit {
		t.Fatalf("identity binding size %d, verifier limit %d, error %v", len(record.Binding), limit, err)
	}
	for _, asArray := range []bool{false, true} {
		var oversize any = make([]byte, limit+1)
		if asArray {
			oversize = make([]int, limit+1)
		}
		raw, err := json.Marshal([]any{oversize, record.Binding})
		if err != nil {
			t.Fatal(err)
		}
		var ids bytes.Buffer
		err = writeStorageJoinListClientIds(&ids, BlobOf(raw), fixture.networkId, listener.sidecarId, record.IdentityPublicKey, true)
		if err != nil || !bytes.Equal(ids.Bytes(), listener.clientId[:]) {
			t.Fatalf("octet array %t wrote %d id bytes, error %v", asArray, ids.Len(), err)
		}
	}
}

// The signed wrapper is canonical, so padding it cannot make a valid binding.
// Check the inclusive wire limit directly and require the ordinary verifier
// to reject both padded prefixes before the genuine entry is used.
func TestStorageJoinListBindingDecoderBoundary(t *testing.T) {
	fixture := newTestSocketListenersSource(t, NewId())
	listener := fixture.newListener(t)
	record := fixture.records[listener.sidecarId]
	limit := DefaultSidecarIdentityBindingSettings().MaxByteCount
	if len(record.Binding) >= limit {
		t.Fatalf("binding size %d must leave padding space below %d", len(record.Binding), limit)
	}
	over := make([]byte, limit+1)
	copy(over, record.Binding)
	exact := over[:limit]
	for _, padded := range [][]byte{exact, over} {
		if _, err := VerifySidecarIdentityBinding(padded); !errors.Is(err, ErrSidecarBindingInvalid) {
			t.Fatalf("padded binding of %d bytes returned %v", len(padded), err)
		}
	}
	for _, encoding := range []string{"base64", "octets"} {
		func(t *testing.T) {
			encode := func(data []byte) any {
				if encoding == "base64" {
					return data
				}
				values := make([]int, len(data))
				for i, value := range data {
					values[i] = int(value)
				}
				return values
			}
			raw, err := json.Marshal([]any{encode(over), encode(exact), encode(record.Binding)})
			if err != nil {
				t.Fatal(err)
			}
			wire := openStorageJoinListWire(BlobOf(raw))
			defer wire.input.Close()
			index := 0
			err = wire.ReadArray(func() error {
				got, oversized, err := wire.readBytes(limit)
				if err != nil {
					return err
				}
				switch index {
				case 0:
					if !oversized || got != nil {
						t.Fatalf("limit plus one kept %d bytes, oversized %v", len(got), oversized)
					}
				case 1:
					if oversized || !bytes.Equal(got, exact) {
						t.Fatalf("at the limit kept %d bytes, oversized %v", len(got), oversized)
					}
				case 2:
					if oversized || !bytes.Equal(got, record.Binding) {
						t.Fatal("reading the next canonical binding lost bytes")
					}
				}
				index++
				return nil
			})
			if err == nil {
				err = wire.End()
			}
			if err != nil || index != 3 {
				t.Fatalf("read %d entries, error %v", index, err)
			}
			var ids bytes.Buffer
			err = writeStorageJoinListClientIds(&ids, BlobOf(raw), fixture.networkId, listener.sidecarId, record.IdentityPublicKey, true)
			if err != nil || !bytes.Equal(ids.Bytes(), listener.clientId[:]) {
				t.Fatalf("wrote %d id bytes, error %v", ids.Len(), err)
			}
		}(t)
	}
}

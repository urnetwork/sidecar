//go:build !sidecar_http && !sidecar_page && !ios_extension

// POST /sidecar/hint on the fake api (D-PROTO-24, §6.8's Local stores; FS-129's wakes case), the copy of
// server/controller/sidecar_hint_controller.go: a Community store's holder asks api to hint the subscribers whose lease
// is live and whose hints stream to it is closed, and the route runs §6.8's script and §18.7's evs-class enqueue for
// each through the waking pushservice.HintWriter a test serves it with (ServeSidecarHint), so the test's push sender
// wakes a sleeping phone as §19.4's does.
//
//	format   1 to sidecar.SidecarHintMaxItemCount items, each one sidecar.ValidSidecarHintItem takes, with no other
//	         field, so no hint bytes reach api; any other body 400 for the whole call, nothing counted or written
//	caller   the bearer's client bound to an active sidecar identity of its own network: any other client 403, a
//	         forwarding client's in the strict_exp gate's text, and an unknown bearer 401
//	rate     FakeApiSidecarHintSettings.ItemsPerWindow items a Window per network, on the api's clock, all of a call's
//	         items or none, a refused item among them; past it 429 {error, code rate_limited, retry_after_ms} with
//	         Retry-After, nothing counted or written
//	targets  each item's sidecar's newest binding's client, while the identity is active and of the caller's network
//	         and the client is not removed; any other item answers 403 alone and is not written
//	effect   per item, the writer's HintClient with the topic, the version and EVS_HEAD_CHANGED and no hint bytes: 200,
//	         or 503 for an item whose write failed
//
// The route is served once a test calls ServeSidecarHint, as api serves it once M8's wake switch is on; until then the
// mux answers 404. It keeps each item of each call it counted, which is all api learns of the holder's store (Items),
// and each item's target and answer (Hinted).

package sidecartest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/pushservice"
)

// The route's pattern on the api's mux.
const fakeApiSidecarHintRoute = "POST /sidecar/hint"

// The fake route's limits, every one a setting (QD-702).
type FakeApiSidecarHintSettings struct {
	// The items a network's callers may ask for in one Window: 600, server's SidecarHintRateSettings.ItemsPerWindow.
	ItemsPerWindow int
	// 1 min: the rate's window, turning on the api's clock.
	Window time.Duration
}

// server's limits (DefaultSidecarHintRateSettings).
func DefaultFakeApiSidecarHintSettings() *FakeApiSidecarHintSettings {
	return &FakeApiSidecarHintSettings{
		ItemsPerWindow: 600,
		Window:         1 * time.Minute,
	}
}

// One item the route answered: the client it wrote for, zero for a target it refused, and the item's status.
type FakeApiSidecarHinted struct {
	Item     *sidecar.SidecarHintItem
	ClientId sidecar.Id
	Status   int
}

// POST /sidecar/hint as ServeSidecarHint serves it. Safe for concurrent use.
type FakeApiSidecarHintRoute struct {
	api      *FakeApi
	writer   *pushservice.HintWriter
	settings *FakeApiSidecarHintSettings

	stateLock sync.Mutex
	// each network's window, by its index on the api's clock, and the items counted in it
	windows map[sidecar.Id]*fakeApiSidecarHintWindow
	// every item of every call the route counted, in order, and each one's answer
	items  []*sidecar.SidecarHintItem
	hinted []*FakeApiSidecarHinted
}

// One network's rate window.
type fakeApiSidecarHintWindow struct {
	index     int64
	usedCount int
}

// Serves POST /sidecar/hint from now on, each target's hint written through writer, a waking one for its wakes to be
// enqueued (pushservice.NewWakingHintWriter); settings nil takes the defaults. An api serves the route once: a second
// call fails, and so do two at once.
func (self *FakeApi) ServeSidecarHint(writer *pushservice.HintWriter, settings *FakeApiSidecarHintSettings) (*FakeApiSidecarHintRoute, error) {
	if writer == nil {
		return nil, errors.New("fake api: POST /sidecar/hint needs its hint writer")
	}
	if settings == nil {
		settings = DefaultFakeApiSidecarHintSettings()
	}
	if settings.ItemsPerWindow <= 0 || settings.Window < time.Millisecond {
		return nil, fmt.Errorf("fake api: POST /sidecar/hint's rate of %d items a %s", settings.ItemsPerWindow, settings.Window)
	}
	probe, err := http.NewRequest(http.MethodPost, self.settings.Origin+"/sidecar/hint", nil)
	if err != nil {
		return nil, err
	}
	if _, pattern := self.mux.Handler(probe); pattern == fakeApiSidecarHintRoute {
		return nil, errors.New("fake api: POST /sidecar/hint is served already")
	}
	route := &FakeApiSidecarHintRoute{
		api:      self,
		writer:   writer,
		settings: settings,
		windows:  map[sidecar.Id]*fakeApiSidecarHintWindow{},
	}
	self.mux.HandleFunc(fakeApiSidecarHintRoute, self.counted(fakeApiSidecarHintRoute, route.serve))
	return route, nil
}

// Every item of every call the route counted, in order: what api learned of the holder's store.
func (self *FakeApiSidecarHintRoute) Items() []*sidecar.SidecarHintItem {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	items := make([]*sidecar.SidecarHintItem, len(self.items))
	for i, item := range self.items {
		copied := *item
		items[i] = &copied
	}
	return items
}

// Each counted item's target and answer, in order.
func (self *FakeApiSidecarHintRoute) Hinted() []*FakeApiSidecarHinted {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hinted := make([]*FakeApiSidecarHinted, len(self.hinted))
	for i, answer := range self.hinted {
		copied := *answer
		item := *answer.Item
		copied.Item = &item
		hinted[i] = &copied
	}
	return hinted
}

// The file header's format, caller, rate, targets and effect, in server's order.
func (self *FakeApiSidecarHintRoute) serve(writer http.ResponseWriter, request *http.Request) {
	api := self.api
	client, _ := api.requireClient(writer, request)
	if client == nil {
		return
	}
	if client.forwardOnly {
		http.Error(writer, fakeApiStrictExpRefusedText, http.StatusForbidden)
		return
	}
	args, ok := self.read(writer, request)
	if !ok {
		return
	}
	if !api.boundSidecarClient(client) {
		fakeApiRefuse(writer, http.StatusForbidden, "forbidden", "The caller is no sidecar's client.", nil)
		return
	}
	if retryAfterMs := self.count(client.networkId, args.Hints); 0 < retryAfterMs {
		writer.Header().Set("Retry-After", strconv.FormatInt((retryAfterMs+999)/1000, 10))
		fakeApiRefuse(writer, http.StatusTooManyRequests, "rate_limited", "The network's hints are at their limit.", map[string]any{
			"retry_after_ms": retryAfterMs,
		})
		return
	}
	targets := api.sidecarHintTargets(client.networkId, args.Hints)
	result := &sidecar.SidecarHintResult{Results: make([]*sidecar.SidecarHintItemResult, len(args.Hints))}
	for i, item := range args.Hints {
		status := http.StatusOK
		clientId, ok := targets[item.SidecarId]
		if !ok {
			status = http.StatusForbidden
		} else {
			// the format's check took it
			version, _ := sidecar.ParseSidecarHintVersion(item.Version)
			_, err := self.writer.HintClient(request.Context(), connect.Id(clientId), &sidecar.ClientHint{
				Topic:   item.Topic,
				Version: version,
				Kind:    uint32(protocol.MessageType_EVS_HEAD_CHANGED),
			})
			if err != nil {
				status = http.StatusServiceUnavailable
			}
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.hinted = append(self.hinted, &FakeApiSidecarHinted{Item: item, ClientId: clientId, Status: status})
		}()
		result.Results[i] = &sidecar.SidecarHintItemResult{Status: status}
	}
	fakeApiWriteJson(writer, http.StatusOK, result)
}

// The body as the format takes it, false after answering 400.
func (self *FakeApiSidecarHintRoute) read(writer http.ResponseWriter, request *http.Request) (*sidecar.SidecarHintArgs, bool) {
	refuse := func() (*sidecar.SidecarHintArgs, bool) {
		fakeApiRefuse(writer, http.StatusBadRequest, "bad_request", fmt.Sprintf("1 to %d hints, each a sidecar_id, an evs topic, a decimal version and kind %s.", sidecar.SidecarHintMaxItemCount, sidecar.SidecarHintKindEvsHeadChanged), nil)
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, self.api.settings.MaxRequestByteCount+1))
	if err != nil || self.api.settings.MaxRequestByteCount < int64(len(body)) {
		return refuse()
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	args := &sidecar.SidecarHintArgs{}
	if err := decoder.Decode(args); err != nil || decoder.More() {
		return refuse()
	}
	if len(args.Hints) == 0 || sidecar.SidecarHintMaxItemCount < len(args.Hints) {
		return refuse()
	}
	for _, item := range args.Hints {
		if !sidecar.ValidSidecarHintItem(item) {
			return refuse()
		}
	}
	return args, true
}

// Counts items against networkId's window, all or none. A late request cannot reset a newer window. Returns 0 when
// counted or the wait until the next window in ms.
func (self *FakeApiSidecarHintRoute) count(networkId sidecar.Id, items []*sidecar.SidecarHintItem) int64 {
	nowMs := self.api.clock.Now().UnixMilli()
	windowMs := self.settings.Window.Milliseconds()
	index := nowMs / windowMs
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	window := self.windows[networkId]
	if window != nil && index < window.index {
		return max(1, (index+1)*windowMs-nowMs)
	}
	if window == nil || window.index != index {
		window = &fakeApiSidecarHintWindow{index: index}
		self.windows[networkId] = window
	}
	if self.settings.ItemsPerWindow < window.usedCount+len(items) {
		return max(1, (index+1)*windowMs-nowMs)
	}
	window.usedCount += len(items)
	for _, item := range items {
		copied := *item
		self.items = append(self.items, &copied)
	}
	return 0
}

// Whether client is bound to an active sidecar identity of its own network, as server's GetSidecarIdentityByClient reads
// POST /sidecar/hint's caller.
func (self *FakeApi) boundSidecarClient(client *fakeApiClient) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	binding := self.core.clientBindings[client.clientId]
	if binding == nil {
		return false
	}
	identity := self.core.identities[binding.sidecarId]
	return identity != nil && identity.networkId == client.networkId && identity.status == fakeApiIdentityActive
}

// Each of items' sidecars that names a client of networkId, by sidecar: its newest binding's client, while its identity
// is active and of networkId and the client is not removed, as server's GetSidecarHintTargetClients reads them.
func (self *FakeApi) sidecarHintTargets(networkId sidecar.Id, items []*sidecar.SidecarHintItem) map[sidecar.Id]sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	targets := map[sidecar.Id]sidecar.Id{}
	for _, item := range items {
		if _, ok := targets[item.SidecarId]; ok {
			continue
		}
		identity := self.core.identities[item.SidecarId]
		if identity == nil || identity.networkId != networkId || identity.status != fakeApiIdentityActive {
			continue
		}
		for clientId, binding := range self.core.clientBindings {
			if binding.sidecarId == item.SidecarId && binding.generation == identity.newest && !self.removedClientIds[clientId] {
				targets[item.SidecarId] = clientId
				break
			}
		}
	}
	return targets
}

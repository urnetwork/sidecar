//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The enrolled Worker's outbound SSH client (HARN-M14-10, QD-2095).
// A verified port owns one control and one enrollment. Neither the page
// nor an RPC caller chooses a local identity, an address or a route.
package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Defer C4 and enrollment until a remote request. An offline start of a
// local page Harness should not require a working remote host.
type pageHarnessRemote struct {
	core    *Sidecar
	lock    sync.Mutex
	closed  bool
	binding *pageHarnessBinding
	// Takes back what lets the rest of the page's core bind this first (remoteHarnessComponent.binder).
	unbind func()
}

// A single generation's ports, credentials and roster registrations.
// Concurrent calls use the control's own individual view locks.
type pageHarnessBinding struct {
	core       *Sidecar
	overlay    *PageOverlay
	private    *appSshHost
	identity   *SidecarIdentity
	member     Id
	generation context.Context
	life       context.Context
	cancel     context.CancelFunc
	control    *HarnessRemoteControl
	remove     func()
	unwatch    func()
	stop       func() bool
}

// One host on the Worker's original network. It cannot change its
// enrollment by supplying a second device or by replacing a view id.
func (self *Sidecar) NewPageHarnessRemote() HarnessPageRemote {
	remote := &pageHarnessRemote{core: self}
	remote.unbind = self.installRemoteHarnessBinder(func() error {
		_, err := remote.bind()
		return err
	})
	return remote
}

// PageDeviceAdmission checks current verified consent and excludes
// burner, parked, tagged, suspended and revoked devices. The follower
// must still stand at this state under the very same generation.
func (self *pageHarnessBinding) current() bool {
	if self == nil || self.life.Err() != nil || self.overlay.ctx.Err() != nil || self.generation.Err() != nil {
		return false
	}
	identity := self.core.currentIdentity()
	if identity == nil || !self.identity.equal(identity) {
		return false
	}
	overlay, err := self.core.PageOverlay()
	if err != nil || overlay != self.overlay {
		return false
	}
	generation, err := overlay.network.Generation()
	if err != nil || generation == nil || generation.clientId != identity.ClientId || generation.ctx == nil || generation.ctx.Done() != self.generation.Done() {
		return false
	}
	state, err := self.core.verifiedConfigState()
	if err != nil || state == nil {
		return false
	}
	follower := self.core.ConfigFollower()
	if follower == nil {
		return false
	}
	client := follower.Client()
	if client == nil || client.Fork() != nil || client.State() != state {
		return false
	}
	own := pageMemberAdmission(state, identity)
	return own != nil && own.MemberId == self.member
}

// Never substitute a new generation or fresh SSH enrollment for a stale
// handle. A new Worker starts with no remote views.
func (self *pageHarnessRemote) bind() (*pageHarnessBinding, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.core == nil {
		return nil, ErrHarnessPageClosed
	}
	if self.binding != nil {
		return self.binding, nil
	}
	overlay, err := self.core.PageOverlay()
	if err != nil || overlay == nil || overlay.network == nil || overlay.links == nil || overlay.ctx == nil {
		return nil, ErrPageOverlayUnavailable
	}
	identity := self.core.currentIdentity()
	state, err := self.core.verifiedConfigState()
	if err != nil || identity == nil || identity.Generation <= 0 {
		return nil, ErrHarnessRpcRefused
	}
	own := pageMemberAdmission(state, identity)
	if own == nil {
		return nil, ErrHarnessRpcRefused
	}
	generation, err := overlay.network.Generation()
	if err != nil || generation == nil || generation.ctx == nil || generation.ctx.Done() == nil {
		return nil, ErrPageOverlayUnavailable
	}
	life, cancel := context.WithCancel(overlay.ctx)
	b := &pageHarnessBinding{core: self.core, overlay: overlay, identity: identity.clone(), member: own.MemberId, generation: generation.ctx, life: life, cancel: cancel}
	if !b.current() {
		cancel()
		return nil, ErrHarnessRpcRefused
	}
	b.unwatch, err = overlay.network.AddChangeCallback(func() {
		go func() {
			if !b.current() {
				cancel()
			}
		}()
	})
	if err != nil {
		cancel()
		return nil, err
	}
	b.private = &appSshHost{page: b, ctx: life, core: self.core, links: overlay.links, settings: overlay.settings}
	b.remove, err = self.core.InstallSshRoster(b.dial, b.private.dialEnclave, nil)
	if err != nil {
		b.unwatch()
		cancel()
		return nil, err
	}
	b.control = self.core.NewHarnessRemoteControl(life)
	b.stop = context.AfterFunc(generation.ctx, cancel)
	self.binding = b
	context.AfterFunc(life, self.Close)
	return b, nil
}

// Ends all views before unregistering the sole source of new dials.
// Repeated teardown, including a simultaneous generation end, is safe.
func (self *pageHarnessRemote) Close() {
	self.lock.Lock()
	b := self.binding
	self.closed = true
	self.binding = nil
	self.lock.Unlock()
	if self.unbind != nil {
		self.unbind()
	}
	if b != nil {
		b.cancel()
		b.stop()
		b.unwatch()
		b.control.Close()
		b.remove()
	}
}

// Resolve only a unique /32 that the verified overlay links directly to
// this device. The overlay recompiles and checks every link again at dial.
func pageHarnessAddress(compiled *BridgeCompiled, device Id) (netip.AddrPort, error) {
	if compiled == nil || compiled.State == nil || device == (Id{}) {
		return netip.AddrPort{}, ErrPageOverlayRefused
	}
	rules := &bridge.BridgeRules{}
	if proto.Unmarshal(compiled.State.GetRules(), rules) != nil {
		return netip.AddrPort{}, ErrPageOverlayRefused
	}
	var result netip.AddrPort
	for _, entry := range rules.GetEntries() {
		prefix := entry.GetPrefix()
		if prefix.GetLength() != 32 {
			continue
		}
		for _, link := range entry.GetLinks() {
			if !bytes.Equal(link.GetTargetSidecarId(), device.Bytes()) || len(link.GetRuleId()) != 0 || len(link.GetShareId()) != 0 ||
				len(link.GetTargetMemberId()) != len(Id{}) || Id(link.GetTargetMemberId()) == (Id{}) {
				continue
			}
			var ip [4]byte
			binary.BigEndian.PutUint32(ip[:], prefix.GetAddress())
			address := netip.AddrFrom4(ip)
			verified, err := pageOverlayLink(compiled, device, address)
			if err != nil || result.IsValid() || len(entry.GetLinks()) != 1 || !pageOverlaySameLink(link, verified) || !address.IsGlobalUnicast() {
				return netip.AddrPort{}, ErrPageOverlayRefused
			}
			result = netip.AddrPortFrom(address, 22)
		}
	}
	if !result.IsValid() {
		return netip.AddrPort{}, ErrPageOverlayRefused
	}
	return result, nil
}

// This dial is reserved for ordinary devices. No listening path, direct transport or fallback lives here.
func (self *pageHarnessBinding) dial(ctx context.Context, network Id, device Id) (net.Conn, error) {
	if _, agent := HarnessCallFromContext(ctx); agent || !self.current() || network != self.identity.NetworkId || device == (Id{}) || device == self.identity.SidecarId {
		return nil, ErrPageOverlayRefused
	}
	compiled, err := self.overlay.network.Compile(ctx, device)
	if err != nil {
		return nil, err
	}
	address, err := pageHarnessAddress(compiled, device)
	if err != nil || !self.current() {
		return nil, ErrPageOverlayRefused
	}
	conn, err := self.overlay.DialContext(ctx, "tcp4", device, address)
	if err != nil {
		return nil, err
	}
	if !self.current() || ctx.Err() != nil {
		conn.Close()
		return nil, ErrPageOverlayRefused
	}
	return conn, nil
}

// The outer Worker decoder has no Network field, including an empty one.
// The same typed operations and protected-dialog filtering as the native
// control apply after the port-specific checks.
func (self *pageHarnessRemote) Call(ctx context.Context, raw json.RawMessage) (any, error) {
	var input struct {
		Operation string          `json:"operation"`
		Harness   string          `json:"harness,omitempty"`
		View      string          `json:"view,omitempty"`
		Body      json.RawMessage `json:"body,omitempty"`
	}
	if _, agent := HarnessCallFromContext(ctx); agent || ctx.Err() != nil || !harnessRemoteBody(raw, &input) || input.Operation == "" || !pageHarnessFields(raw, "remote") {
		return nil, ErrHarnessSpecInvalid
	}
	// The native T9 Join grant is deliberately absent (QD-2098).
	switch input.Operation {
	case "register_key_preview", "register_key":
		// Registration always names this control's enrolled device.
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields["harness"] != nil || fields["view"] != nil {
			return nil, ErrHarnessSpecInvalid
		}
	case "manage", "attach", "list", "watch", "launch", "models", "command", "respond_ui", "events", "unmanage", HarnessRemoteTune, HarnessRemoteStopAsking, HarnessRemoteNames, HarnessRemoteRunAct:
	default:
		return nil, ErrHarnessSpecInvalid
	}
	b, err := self.bind()
	if err != nil {
		return nil, err
	}
	if !b.current() {
		self.Close()
		return nil, ErrHarnessRpcRefused
	}
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(b.life, cancel)
	defer stop()
	reply, err := b.control.Call(request, &HarnessRemoteParams{Operation: input.Operation, Harness: input.Harness, View: input.View, Body: input.Body})
	if !b.current() {
		self.Close()
		return nil, ErrHarnessRpcRefused
	}
	if err != nil {
		if input.Operation == "register_key_preview" || input.Operation == "register_key" {
			if message := pageHarnessKeyRefusal(err); message != "" {
				return nil, &harnessPageRefusal{message: message, err: err}
			}
		}
		return nil, err
	}
	if request.Err() != nil {
		return nil, request.Err()
	}
	return reply, nil
}

// What the page is told of a refused registration of this browser's SSH key: the words that were written for a person,
// and never those of an error they came with. Empty for any other error.
func pageHarnessKeyRefusal(err error) string {
	var refusal *sshKeyRefusal
	if errors.As(err, &refusal) {
		return refusal.Error()
	}
	for _, told := range []error{ErrSshDeviceKeyRefused, ErrSidecarActPresence, ErrSidecarActPending} {
		if errors.Is(err, told) {
			return told.Error()
		}
	}
	return ""
}

// Reject duplicate fields, alternative case spellings and null values
// before the Go decoder can turn them into another operation or defaults.
// The native command parser separately checks which fields can coexist.
func pageHarnessFields(raw json.RawMessage, group string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') || !json.Valid(raw) {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		var value json.RawMessage
		if err != nil || !ok || seen[name] || d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return false
		}
		seen[name] = true
		switch group {
		case "remote":
			switch name {
			case "operation", "harness", "view":
			case "body":
				if !pageHarnessFields(value, name) {
					return false
				}
			default:
				return false
			}
		case "body":
			switch name {
			case "reference", "session", "agent", "text", "mode", "name", "model", "tools", "instructions", "agents", "level", "id", "value", "confirmed", "cancelled", "live", "enclave", "method", "approval", "task", "all":
			case "from", "budget", "params":
				if !pageHarnessFields(value, name) {
					return false
				}
			default:
				return false
			}
		case "from":
			if _, ok := harnessWatchId(name); !ok {
				return false
			}
		case "params":
			switch name {
			// of a tune
			case "model", "id", "after":
			// of a names
			case "network", "name", "audience", "visitor_pays", "open_routes", "grant_id", "port", "service", "expires_ms", "key":
			case "limit", "shown":
				if !pageHarnessFields(value, "limit") {
					return false
				}
			default:
				return false
			}
		case "limit":
			switch name {
			case "nano_usd", "runs":
			default:
				return false
			}
		case "budget":
			switch name {
			case "DayNanoUsd", "MonthNanoUsd", "RunNanoUsd":
			default:
				return false
			}
		default:
			return false
		}
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}')
}

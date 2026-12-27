//go:build !sidecar_http && !ios_extension

// The Sidecar's remote mail binding on the legs that dial evs/store (§15.4's paired mail; D-MAIL-19, D-MAIL-22;
// STORAGE-814.md T60): where a device's mail is, and one call's way to the receiver.
//
//	place    local while this device's store holds the mail repos, or the network is no Community island (hosted,
//	         or a network store, where every device reads the mail itself). Else the receiver is the device the
//	         listeners list shows on smtp/25/mx (§9.6's list, POST /socket/listeners; owner decision 816's answer 23),
//	         read again each MailRemoteSettings.ListingInterval: one that serves before one that does not, then the
//	         lower sidecar_id, as every device orders a race (§15.4). Paired with it, under the key the listing's
//	         binding verified and the island's admission names, the place is remote; else on_receiver naming it. With
//	         none listed, the last receiver this island read through, while still paired, is remote and offline;
//	         with no such receiver, on_receiver naming none where mail is on for the network, and local where it is
//	         not, so the calls answer as they always have
//	dial     one stream to the receiver's evs/store marked island, as the pairing route's is (storage_pair_route.go):
//	         the island listing gives its store_genesis, the dial holds the verified sidecar to it, and the Hello's
//	         identity key must be the one this island admits it under. A receiver with no island listing, or a dial
//	         that fails, answers *EvsHolderOfflineError naming it. Each call takes a transport of its own, closed
//	         with the reply
//
// The last receiver is kept in the mail component's sealed directory (remote-receiver.json), so a restart while the
// receiver is away still finds its cache; an unpairing forgets it. Nothing here logs a receiver (I-13). Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Gives MailClient the Sidecar's binding on the legs that dial evs/store.
func init() {
	mailRemoteSidecarBindingFor = func(sidecar *Sidecar, client *MailClient) MailRemoteBinding {
		return &mailRemoteSidecar{sidecar: sidecar, client: client}
	}
}

// The file the last receiver is kept in, beside the cache's directory.
const mailRemoteReceiverFileName = "remote-receiver.json"

// The Sidecar's binding for one client.
type mailRemoteSidecar struct {
	sidecar *Sidecar
	client  *MailClient

	stateLock sync.Mutex
	// the smtp/25/mx listing as last read, and when
	listed   []*SocketListenerInfo
	listedAt time.Time
	// the last receiver read through, loaded from the store at first use
	rememberedLoaded bool
	remembered       *MailPlaceReceiver
}

// See MailRemoteBinding.
func (self *mailRemoteSidecar) Place(ctx context.Context, holdsMail bool) (*MailPlace, error) {
	local := &MailPlace{Kind: MailPlaceLocal, Online: true}
	if holdsMail || self.sidecar.StorageMode() != StorageModeIsland {
		return local, nil
	}
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return local, nil
	}
	receiver := mailRemoteReceiverOf(self.listing(ctx), identity.SidecarId)
	paired := self.sidecar.PairedPeers()
	if receiver != nil {
		place := &MailPlaceReceiver{SidecarId: receiver.SidecarId, ClientId: receiver.ListenerClientId}
		if mailRemotePairedUnder(paired, receiver.SidecarId, bridge.SigningKeyHash(receiver.IdentityPublicKey)) {
			self.remember(place)
			return &MailPlace{Kind: MailPlaceRemote, Receiver: place, Online: true}, nil
		}
		return &MailPlace{Kind: MailPlaceOnReceiver, Receiver: place}, nil
	}
	if remembered := self.rememberedReceiver(); remembered != nil && mailRemotePaired(paired, remembered.SidecarId) {
		return &MailPlace{Kind: MailPlaceRemote, Receiver: remembered, Online: false}, nil
	}
	// read first where nothing said yet whether the network has mail, which can be off on this device alone
	if self.client.enabledForPlace(ctx) || self.client.networkHasMail() {
		return &MailPlace{Kind: MailPlaceOnReceiver}, nil
	}
	return local, nil
}

// The smtp/25/mx listing, read again once ListingInterval has passed; nil where it cannot be read.
func (self *mailRemoteSidecar) listing(ctx context.Context) []*SocketListenerInfo {
	now := self.client.clock.Now()
	self.stateLock.Lock()
	if !self.listedAt.IsZero() && now.Sub(self.listedAt) < self.client.remoteSettings().ListingInterval {
		listed := self.listed
		self.stateLock.Unlock()
		return listed
	}
	self.stateLock.Unlock()
	address, err := ParseSocketAddress(aclMailReceiverName)
	if err != nil {
		return nil
	}
	listeners, err := self.sidecar.ListSocketListeners(ctx, address)
	var listed []*SocketListenerInfo
	if err == nil && listeners != nil {
		listed = listeners.Listeners
	}
	self.stateLock.Lock()
	self.listed, self.listedAt = listed, now
	self.stateLock.Unlock()
	return listed
}

// Reads the listing again at the next place: a call met the receiver away.
func (self *mailRemoteSidecar) relist() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listedAt = time.Time{}
}

// The receiver among listed, this device left out: one that serves before one that does not, then the lower
// sidecar_id, bytewise (§15.4's order); nil for none.
func mailRemoteReceiverOf(listed []*SocketListenerInfo, selfId Id) *SocketListenerInfo {
	var chosen *SocketListenerInfo
	for _, listener := range listed {
		if listener == nil || listener.SidecarId == (Id{}) || listener.SidecarId == selfId || listener.Draining {
			continue
		}
		switch {
		case chosen == nil:
			chosen = listener
		case listener.Serving && !chosen.Serving:
			chosen = listener
		case listener.Serving == chosen.Serving && bytes.Compare(listener.SidecarId.Bytes(), chosen.SidecarId.Bytes()) < 0:
			chosen = listener
		}
	}
	return chosen
}

// Whether paired holds sidecarId.
func mailRemotePaired(paired []PairedPeer, sidecarId Id) bool {
	for _, peer := range paired {
		if peer.SidecarId == sidecarId {
			return true
		}
	}
	return false
}

// Whether paired holds sidecarId under the identity key whose hash is keySha256.
func mailRemotePairedUnder(paired []PairedPeer, sidecarId Id, keySha256 [bridge.SigningKeyHashSize]byte) bool {
	for _, peer := range paired {
		if peer.SidecarId == sidecarId && peer.IdentityKeySha256 == keySha256 {
			return true
		}
	}
	return false
}

// The last receiver read through, from the store at first use.
func (self *mailRemoteSidecar) rememberedReceiver() *MailPlaceReceiver {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.rememberedLoaded {
		self.rememberedLoaded = true
		if reader, err := self.client.store.Open(mailRemoteReceiverFileName); err == nil {
			data, readErr := io.ReadAll(io.LimitReader(reader, int64(self.client.remoteSettings().SmallJsonMaxByteCount)))
			reader.Close()
			receiver := &MailPlaceReceiver{}
			if readErr == nil && json.Unmarshal(data, receiver) == nil && receiver.SidecarId != (Id{}) {
				self.remembered = receiver
			}
		}
	}
	return self.remembered
}

// Keeps receiver as the last read through, written once it changes.
func (self *mailRemoteSidecar) remember(receiver *MailPlaceReceiver) {
	held := self.rememberedReceiver()
	if held != nil && *held == *receiver {
		return
	}
	copied := *receiver
	self.stateLock.Lock()
	self.remembered = &copied
	self.stateLock.Unlock()
	data, err := json.Marshal(&copied)
	if err != nil {
		return
	}
	writer, err := self.client.store.Create(mailRemoteReceiverFileName)
	if err != nil {
		return
	}
	defer writer.Close()
	if _, err := writer.Write(data); err == nil {
		writer.Commit()
	}
}

// See MailRemoteBinding.
func (self *mailRemoteSidecar) Forget(receiverId Id) {
	self.stateLock.Lock()
	held := self.remembered
	if held != nil && held.SidecarId == receiverId {
		self.remembered = nil
	}
	self.stateLock.Unlock()
	if held != nil && held.SidecarId == receiverId {
		self.client.store.Remove(mailRemoteReceiverFileName)
	}
}

// See MailRemoteBinding.
func (self *mailRemoteSidecar) Caller(place *MailPlace) (MailRemoteCaller, error) {
	if place == nil || place.Kind != MailPlaceRemote || place.Receiver == nil {
		return nil, ErrMailRemoteRefused
	}
	return &mailRemoteSidecarCaller{binding: self, receiver: *place.Receiver}, nil
}

// One receiver's calls over its evs/store.
type mailRemoteSidecarCaller struct {
	binding  *mailRemoteSidecar
	receiver MailPlaceReceiver
}

// The offline error for the receiver, cause its dial's.
func (self *mailRemoteSidecarCaller) offline(cause error) error {
	return self.offlineAfter(cause, false)
}

// As offline. dialed is whether a stream to the receiver opened: it may then have done what the call asked, and the
// cause says so.
func (self *mailRemoteSidecarCaller) offlineAfter(cause error, dialed bool) error {
	if dialed {
		cause = fmt.Errorf("the call %w: %w", errAnswerLost, cause)
	}
	self.binding.relist()
	return &EvsHolderOfflineError{HolderId: self.receiver.SidecarId, Holder: self.receiver.Name, Err: cause}
}

// See MailRemoteCaller.
func (self *mailRemoteSidecarCaller) Call(ctx context.Context, call string, request []byte) (*MailRemoteReply, error) {
	sidecar := self.binding.sidecar
	var admitted *PairedPeer
	for _, peer := range sidecar.PairedPeers() {
		if peer.SidecarId == self.receiver.SidecarId {
			admitted = &peer
		}
	}
	if admitted == nil {
		return nil, &MailOnReceiverError{Receiver: &self.receiver}
	}
	candidate, err := sidecar.islandPairings().candidate(ctx, self.receiver.SidecarId)
	if err != nil {
		return nil, self.offline(err)
	}
	target := *candidate
	target.expectedKeySha256 = admitted.IdentityKeySha256
	holder := &StorageHolder{SidecarId: target.SidecarId, Mark: SocketStoreAppModeIsland, StoreGenesis: target.StoreGenesis}
	dialed := atomic.Bool{}
	transport, err := NewStorageTransport(&StorageTransportArgs{
		Dial: func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			conn, err := sidecar.DialStoreHolder(ctx, holder, kind)
			if err != nil {
				return nil, err
			}
			if _, _, err := islandPairingDialedPeer(conn, &target); err != nil {
				conn.Close()
				return nil, err
			}
			dialed.Store(true)
			return conn, nil
		},
		Settings: sidecar.storageSettings(),
	})
	if err != nil {
		return nil, err
	}
	closeIdle := func() {
		if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, StorageServiceUrl+MailRemoteRoutePrefix+call, bytes.NewReader(request))
	if err != nil {
		closeIdle()
		return nil, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := transport.RoundTrip(httpRequest)
	if err != nil {
		closeIdle()
		if errors.Is(err, errIslandPairingPeerKey) {
			// another key answered than the one this island admits: no receiver of this pairing
			return nil, fmt.Errorf("%w: %w", ErrMailRemoteRefused, err)
		}
		return nil, self.offlineAfter(err, dialed.Load())
	}
	settings := self.binding.client.remoteSettings()
	return mailRemoteReplyOf(response, settings, closeIdle)
}

// The reply response carries, its body closed with closeIdle after it; a refusal's code as its sentinel.
func mailRemoteReplyOf(response *http.Response, settings *MailRemoteSettings, closeIdle func()) (*MailRemoteReply, error) {
	closeAll := func() {
		response.Body.Close()
		closeIdle()
	}
	if response.StatusCode != http.StatusOK {
		defer closeAll()
		data, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.SmallJsonMaxByteCount)))
		refusal := &mailRemoteError{}
		if err != nil || json.Unmarshal(data, refusal) != nil || refusal.Code == "" {
			// the store's own word on a peer it refuses every route, or no route's at all
			return nil, ErrMailRemoteRefused
		}
		return nil, refusal.asError()
	}
	payload, body, err := readMailRemoteFrame(response.Body, settings.ReplyJsonMaxByteCount, settings.ReplyBodyMaxByteCount)
	if err != nil {
		closeAll()
		return nil, err
	}
	return &MailRemoteReply{Json: payload, Body: &mailRemoteCacheBody{reader: body, closer: mailRemoteCloser(closeAll)}}, nil
}

// A func as an io.Closer.
type mailRemoteCloser func()

// See io.Closer.
func (self mailRemoteCloser) Close() error {
	self()
	return nil
}

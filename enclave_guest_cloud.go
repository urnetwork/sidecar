//go:build !ios_extension && !sidecar_http

// The guest's side of §11.7's steps in the person's own cloud (DESIGN-COMPUTE §11.7, §11.10; D-ENC-20; STORAGE-814's
// T71), where no broker takes part: the VM enrolls with the invite its metadata carries before any device admits it,
// so the settings a broker's incarnation finds in its sealed bundle come to it afterwards, over the overlay, from the
// device that made B (cloud_enclave.go's SealSettings and SendSettings):
//
//	settings   ENCLAVE_SETTINGS (0x1408, storage-plan-cloud-settings-rpc's peer RPC pair, QD-1543) answered only to the
//	           device B names as its maker, over a verified session that stands on an admission; its body one sealed
//	           bundle within the format's bound, unknown fields refused. The bundle opens with P under B's binding and
//	           carries no auth key (OpenEnclaveSettingsBundle); P is erased once one opened, so a second bundle never
//	           opens. It must name the sidecar this incarnation enrolled as. The daemon takes it (Take) once; the same
//	           bytes again answer the same ENCLAVE_SETTINGS_RESULT, SHA-256 of them, and any other bytes are refused
//	           after one was opened. A bundle that does not open leaves P, since only the maker device is heard
//
// Held, each failing closed: the cloud launch source that reads B, the nonce and the invite from the VM's metadata
// alone (cloud-boot's metadata reader, which this file should reuse rather than duplicate), the evidence for the
// metadata's nonce framed onto the serial console at boot (FrameCloudEnclaveEvidence), enrollment with the invite
// before admission, and the data disk mounted on the store directory before the store opens (EnclaveDataDisk).
// EnclaveGuest.Boot is the broker's shape, and no cloud boot builds this server yet.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An ENCLAVE_SETTINGS server without what it needs: no B of the person's own cloud, no sidecar, no open or take.
var ErrEnclaveSettingsServerInvalid = errors.New("enclave settings: a server needs a cloud B, its sidecar, an open and a take")

// What binds the ENCLAVE_SETTINGS server to one cloud incarnation.
type EnclaveSettingsServerArgs struct {
	// B as the guest read it from the VM's metadata: of the person's own cloud, naming the device that made it.
	Bootstrap []byte
	// The sidecar this incarnation enrolled as, which the bundle must name.
	SidecarId Id
	// Nil is DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
	// Opens one sealed bundle with P under B's binding and erases P once one opened (NewEnclaveSettingsOpener over the
	// guest's P). Required.
	Open func(sealed []byte) (*protocol.EnclaveProvisionBundle, error)
	// Takes the opened settings into the daemon: the genesis anchor and head it checks against its own enrollment, the
	// enclave's settings and an agents' harness config. Called until it succeeds once, with the one bundle. Required.
	Take func(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error
}

// See the file header. Attaches the one incarnation's handler to successive client generations.
type EnclaveSettingsServer struct {
	makerId   Id
	sidecarId Id
	formats   EnclaveFormatSettings
	open      func(sealed []byte) (*protocol.EnclaveProvisionBundle, error)
	take      func(ctx context.Context, bundle *protocol.EnclaveProvisionBundle) error
	closed    atomic.Bool

	stateLock    sync.Mutex
	opened       *protocol.EnclaveProvisionBundle
	openedSha256 [sha256.Size]byte
	taking       bool
	taken        bool
}

// A server for the cloud incarnation B names.
func NewEnclaveSettingsServer(args *EnclaveSettingsServerArgs) (*EnclaveSettingsServer, error) {
	if args == nil || args.Open == nil || args.Take == nil || args.SidecarId == (Id{}) {
		return nil, ErrEnclaveSettingsServerInvalid
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, formats)
	if err != nil {
		return nil, err
	}
	makerId, err := IdFromBytes(bootstrap.GetSidecarId())
	if err != nil || bootstrap.GetCloud() == "" {
		return nil, fmt.Errorf("%w: B is no cloud incarnation's", ErrEnclaveSettingsServerInvalid)
	}
	return &EnclaveSettingsServer{
		makerId: makerId, sidecarId: args.SidecarId, formats: *formats, open: args.Open, take: args.Take,
	}, nil
}

// The Sidecar component that serves ENCLAVE_SETTINGS.
func (self *EnclaveSettingsServer) Name() string {
	return "enclave-settings"
}

// Serves ENCLAVE_SETTINGS on this verified peer dispatcher until the generation ends.
func (self *EnclaveSettingsServer) Attach(env *SidecarEnv) error {
	if env.Subprotocol == nil || self.closed.Load() {
		return ErrEnclaveSettingsServerInvalid
	}
	remove, err := env.Subprotocol.Handle(protocol.MessageType_ENCLAVE_SETTINGS, self.handle, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(env.Ctx, remove)
	return nil
}

// Stops answering ENCLAVE_SETTINGS.
func (self *EnclaveSettingsServer) Close() {
	self.closed.Store(true)
}

// Whether the daemon took a bundle.
func (self *EnclaveSettingsServer) Taken() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.taken
}

// The file header's settings row, the requester and the body checked before anything opens.
func (self *EnclaveSettingsServer) handle(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if self.closed.Load() {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	if request == nil || request.Peer == nil || request.Peer.Admission == nil || request.Peer.SidecarId != self.makerId {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	settingsRequest := &protocol.EnclaveSettingsRequest{}
	// The one bytes field has only a tag and a length besides its sealed bytes.
	if len(request.Body) > protowire.SizeTag(1)+protowire.SizeBytes(self.formats.BundleMaxByteCount) ||
		proto.Unmarshal(request.Body, settingsRequest) != nil || len(settingsRequest.ProtoReflect().GetUnknown()) != 0 ||
		len(settingsRequest.GetSealedBundle()) == 0 {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sealedSha256 := sha256.Sum256(settingsRequest.GetSealedBundle())
	bundle, mustTake, err := self.openOnce(settingsRequest.GetSealedBundle(), sealedSha256)
	if err != nil {
		return nil, err
	}
	if mustTake {
		// the barriers with no lock held: a held one stalls only this request
		testHookBarrier("enclave.guest_cloud.settings.before", self.sidecarId.String())
		err := self.take(ctx, bundle)
		testHookBarrier("enclave.guest_cloud.settings.after", self.sidecarId.String())
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.taking = false
			self.taken = err == nil
		}()
		if err != nil {
			return nil, err
		}
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveSettingsResult{SealedBundleSha256: sealedSha256[:]})
}

// The one bundle, opened now or before from these same bytes, and whether this request is the one to take it: false
// once taken. A take still running answers UNAVAILABLE, so the daemon never takes the bundle twice at once.
func (self *EnclaveSettingsServer) openOnce(sealed []byte, sealedSha256 [sha256.Size]byte) (*protocol.EnclaveProvisionBundle, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.opened != nil && self.openedSha256 != sealedSha256 {
		return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: "another bundle was opened"}
	}
	if self.opened == nil {
		bundle, err := self.open(sealed)
		if err != nil {
			return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
		}
		if !bytes.Equal(bundle.GetSidecarId(), self.sidecarId.Bytes()) {
			// P is gone with the opening, so this incarnation takes no settings now: the device deletes it
			return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT, Message: "the bundle names another sidecar"}
		}
		self.opened, self.openedSha256 = bundle, sealedSha256
	}
	switch {
	case self.taken:
		return self.opened, false, nil
	case self.taking:
		return nil, false, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "the settings are being taken"}
	}
	self.taking = true
	return self.opened, true, nil
}

// An EnclaveSettingsServerArgs.Open over P's seed for the incarnation B names: each call opens a bundle under B's
// binding (OpenEnclaveSettingsBundle), and the first that opens clears the seed, after which every call refuses. The
// seed is the guest's and is cleared in place.
func NewEnclaveSettingsOpener(provisioningSeed []byte, bootstrapBytes []byte, formats *EnclaveFormatSettings) (func(sealed []byte) (*protocol.EnclaveProvisionBundle, error), error) {
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, formats)
	if err != nil {
		return nil, err
	}
	binding, err := NewEnclaveBundleBinding(bootstrap, bootstrapBytes)
	if err != nil {
		return nil, err
	}
	stateLock := sync.Mutex{}
	return func(sealed []byte) (*protocol.EnclaveProvisionBundle, error) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if len(provisioningSeed) == 0 {
			return nil, fmt.Errorf("%w: P is erased", ErrEnclaveBundleInvalid)
		}
		provisioningKey, err := hpke.MLKEM768X25519().NewPrivateKey(provisioningSeed)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
		}
		bundle, err := OpenEnclaveSettingsBundle(provisioningKey, sealed, binding, formats)
		if err != nil {
			return nil, err
		}
		clear(provisioningSeed)
		provisioningSeed = nil
		return bundle, nil
	}, nil
}

//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A key whose bundle signs an admission api refuses, here one api never marked pre-approved, still enrolls its device
// (§5.6; START-3): ur connect gets the refusal, and the daemon hosts the network at once, as it would after a restart, so
// ur status names a device that waits for a person and the next network's key finds an unenrolled Sidecar.
func TestADaemonHostsADeviceWhoseAdmissionWasRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	device, err := net.StartSidecar("runner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.AwaitState(ctx, sidecar.SidecarStateUnenrolled); err != nil {
		t.Fatal(err)
	}
	owner := sidecartest.NewConfigLogSuiteWorldFor(ctx, nil, net.DefaultNetworkId(), sidecar.NewId(), sidecar.NewId())
	if err := owner.Start(device.Api); err != nil {
		t.Fatal(err)
	}
	tagId := sidecar.NewId()
	rows, err := owner.TagOwnerRows(tagId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.PostFold(device.Api, rows); err != nil {
		t.Fatal(err)
	}
	signingSeed, readerSeed := make([]byte, 32), make([]byte, 32)
	signingSeed[0], readerSeed[0] = 0x51, 0x52
	delegationKey, err := bridge.NewSigningKey(signingSeed)
	if err != nil {
		t.Fatal(err)
	}
	readerKey, err := sidecar.LoadGkmDelegationKey(readerSeed)
	if err != nil {
		t.Fatal(err)
	}
	signedDelegation := owner.SignAsOwner(bridge.SignedType_SIGNED_DELEGATION, &protocol.Delegation{
		Header:               owner.Header(),
		Pubkey:               delegationKey.PublicKey(),
		ReaderXwingPublicKey: readerKey.PublicKey().Bytes(),
		TagIds:               [][]byte{tagId.Bytes()},
		MaxAdmits:            1,
		NotAfter:             owner.Clock().Now().Add(time.Hour).UnixMilli(),
	})
	head, err := device.Api.AppendStatement(ctx, net.DefaultNetworkId(), signedDelegation)
	if err != nil {
		t.Fatal(err)
	}
	delegationId, err := sidecar.DelegationId(signedDelegation)
	if err != nil {
		t.Fatal(err)
	}
	genesis := bridge.GenesisChain(owner.SignedGenesis())
	bundle, err := proto.Marshal(&protocol.AuthKeyBundle{
		Version: 1, GenesisSha256: genesis[:], Head: head, DelegationId: delegationId[:],
		DelegationSigningSeed: signingSeed, DelegationReaderSeed: readerSeed, TagIds: [][]byte{tagId.Bytes()},
	})
	if err != nil {
		t.Fatal(err)
	}

	started := 0
	target := &urDaemonNetwork{
		daemon: startTestUrDaemon(t, shortTestDirectory(t), nil).daemon, instance: device.Instance(),
		start: func(networkId *sidecar.Id) (*sidecar.Sidecar, error) {
			started += 1
			if 1 < started {
				return nil, errors.New("a synthetic second Sidecar")
			}
			return device.Sidecar(), nil
		},
	}
	key := device.Api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: net.DefaultNetworkId(), TagIds: []sidecar.Id{tagId}})
	_, err = target.enroll(ctx, &sidecar.SidecarEnrollCredential{AuthKey: key + "#" + base64.RawURLEncoding.EncodeToString(bundle)}, "")
	if !errors.Is(err, sidecar.ErrSidecarBundleRefused) {
		t.Fatalf("a refused admission: %v", err)
	}
	statuses := target.networkStatuses()
	if len(statuses) != 1 || statuses[0].NetworkId != net.DefaultNetworkId() {
		t.Fatalf("the daemon hosts %+v", statuses)
	}
	// the pages that say where the device stands say why it waits, once the run loop has taken up what the enrollment wrote
	if _, err := device.Sidecar().AwaitIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if state, err := device.Sidecar().JoinState(ctx); err != nil || !state.KeyRefused || state.LetIn {
		t.Errorf("a device whose key was refused stands as %+v, %v", state, err)
	}
	if _, err := target.furtherSidecar(); err == nil || started != 2 {
		t.Errorf("a further network's enrollment took the enrolled Sidecar: %v, %d started", err, started)
	}
}

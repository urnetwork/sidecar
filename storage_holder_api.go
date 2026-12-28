// What an Owner's device tells our servers of which device has the network's own storage (owner decision 1661), and how they
// check it (server's sidecar_storage_holder_model.go). storage_holder_tell.go says when.
//
// The statement is an IndexerSet of the holder, store set and the scope the network's, as the log names one, but under a
// purpose of its own: our servers hold it, and it must never count in the network's log. For a start of an enclave
// enclave_id beside it holds the enclave's tag (EnclaveIdTagAtom), since each start is a device of its own.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose of an IndexerSet that is told to our servers alone, no purpose of the log's.
const storageHolderPurpose = "storage-holder"

// The device that has the network's own storage, as an Owner's device signed it.
type StorageHolderNamed struct {
	HolderId Id
	// the tag of the enclave whose start it is, nil for any other device
	EnclaveId *Id
}

// The statement that names the holder, signed by this device.
func (self *Sidecar) signStorageHolder(networkId Id, named *StorageHolderNamed) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	statement := &protocol.IndexerSet{
		Header:    &bridge.StatementHeader{NetworkId: networkId.Bytes(), Nonce: nonce},
		SidecarId: named.HolderId.Bytes(),
		Scope:     protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Store:     true,
	}
	if named.EnclaveId != nil {
		statement.EnclaveId = named.EnclaveId.Bytes()
	}
	marshal := proto.MarshalOptions{Deterministic: true}
	body, err := marshal.Marshal(statement)
	if err != nil {
		return nil, err
	}
	signed, err := self.signIdentityStatement(storageHolderPurpose, bridge.SignedType_SIGNED_INDEXER_SET, body, nil, false)
	if err != nil {
		return nil, err
	}
	return marshal.Marshal(signed)
}

// The holder that signedBytes names in networkId, signed by signerId, whose identity key is identityKey.
func VerifyStorageHolder(signedBytes []byte, networkId Id, signerId Id, identityKey []byte) (*StorageHolderNamed, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, err
	}
	if !bytes.Equal(signed.GetSignerId(), signerId.Bytes()) || len(signed.GetKeyId()) != 0 {
		return nil, errors.New("a storage's holder is signed by the caller's own identity key")
	}
	if err := bridge.VerifySigned(signed, storageHolderPurpose, bridge.SignedType_SIGNED_INDEXER_SET, bridge.SignedKeyAlgDouble, identityKey); err != nil {
		return nil, err
	}
	statement := &protocol.IndexerSet{}
	if err := proto.Unmarshal(signed.GetBody(), statement); err != nil {
		return nil, err
	}
	if !bytes.Equal(statement.GetHeader().GetNetworkId(), networkId.Bytes()) {
		return nil, errors.New("the statement names another network")
	}
	if !statement.GetStore() || statement.GetRetire() || statement.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
		return nil, errors.New("the statement names no holder of the network's storage")
	}
	named := &StorageHolderNamed{}
	var err error
	if named.HolderId, err = IdFromBytes(statement.GetSidecarId()); err != nil {
		return nil, fmt.Errorf("the statement names no device: %w", err)
	}
	if 0 < len(statement.GetEnclaveId()) {
		enclaveId, err := IdFromBytes(statement.GetEnclaveId())
		if err != nil {
			return nil, fmt.Errorf("the statement names no enclave: %w", err)
		}
		named.EnclaveId = &enclaveId
	}
	return named, nil
}

// POST /sidecar/storage-holder's body.
type sidecarStorageHolderWire struct {
	Signed []byte `json:"signed"`
	From   []Id   `json:"from,omitempty"`
}

// POST /sidecar/storage-holder: api writes which device has the network's own storage from now on. from are the devices and
// the enclaves' tags that it may come from, as this device knows it, none where only a storage that nothing was said of is
// told. A refusal in a 200 is a *SidecarApiError with status 200, storage_taken with the id of the device that has it. The
// same call again changes nothing.
func (self *SidecarApi) StorageHolder(ctx context.Context, signed []byte, from []Id) error {
	route := "POST /sidecar/storage-holder"
	if len(signed) == 0 {
		return fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarRemoveClientReply{}
	if err := self.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "storage_holder",
		method:    http.MethodPost,
		url:       self.settings.ApiUrl + "/sidecar/storage-holder",
		bearer:    true,
	}, &sidecarStorageHolderWire{Signed: signed, From: from}, reply); err != nil {
		return err
	}
	if reply.Error != nil {
		return reply.Error.apiError(route)
	}
	return nil
}

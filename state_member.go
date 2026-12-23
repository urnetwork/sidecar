//go:build !ios_extension

// Whose sidecar an app's state directory holds. An app names an instance by the network and the member
// (SidecarInstanceForMember); a directory named by the network alone, an earlier build's, says whose it is only in the
// client token its sealed keychain keeps.

package sidecar

import (
	"context"
	"errors"
)

// The member whose sidecar of networkId the instance behind args holds, as its own client token names it. It only reads:
// no file and no item of the key store changes. ErrSidecarStoreAbsent where no sidecar is enrolled or its token names
// nobody, ErrSidecarKeystoreLost where its keys are gone; ErrSidecarStoreLocked and ErrSidecarStoreFailed where a later
// call may read it.
func SidecarStateMember(args *SidecarInstanceArgs, networkId Id) (Id, error) {
	if args == nil || args.Backend == nil {
		return Id{}, errInvalidSettings
	}
	reading := *args
	reading.Backend = &sidecarReadBackend{SidecarStoreBackend: args.Backend}
	if args.KeyStore != nil {
		reading.KeyStore = &sidecarReadKeyStore{SidecarKeyStore: args.KeyStore}
	}
	instance, err := NewSidecarInstance(context.Background(), &reading)
	if err != nil {
		return Id{}, err
	}
	defer instance.Close()
	document := instance.currentDocument()
	if document == nil {
		return Id{}, ErrSidecarStoreFailed
	}
	if !document.recordsNetwork(networkId) {
		// asked first, for an unlock makes the keys of an instance that has none
		return Id{}, ErrSidecarStoreAbsent
	}
	if err := instance.Unlock(nil); err != nil {
		return Id{}, err
	}
	instance.operationLock.Lock()
	defer instance.operationLock.Unlock()
	opened, _, err := instance.readNetworkKeychainWithLock(networkId)
	if err != nil {
		return Id{}, err
	}
	defer opened.close()
	memberId, ok := opened.boundMemberId()
	if !ok {
		return Id{}, ErrSidecarStoreAbsent
	}
	return memberId, nil
}

// The member the client token in this keychain names; false for no token, another network's, or one that names nobody.
func (self *keychain) boundMemberId() (Id, bool) {
	encoded, err := self.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarByJwtRecordName)
	if err != nil {
		return Id{}, false
	}
	defer clear(encoded)
	byJwt := string(encoded)
	if networkId, _, ok := sidecarJwtClient(byJwt); !ok || networkId != self.networkId {
		return Id{}, false
	}
	return sidecarJwtRecoveryMemberId(byJwt)
}

var errSidecarReadOnly = errors.New("this instance is only read")

// A backend that is only read.
type sidecarReadBackend struct {
	SidecarStoreBackend
}

// Refuses a new file, which every write begins with.
func (self *sidecarReadBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	return nil, errSidecarReadOnly
}

// Refuses: a sync only follows a write.
func (self *sidecarReadBackend) SyncDirectory(path string) error {
	return errSidecarReadOnly
}

// Refuses to remove a file.
func (self *sidecarReadBackend) Remove(path string) error {
	return errSidecarReadOnly
}

// What a killed write left stays for the instance's own start.
func (self *sidecarReadBackend) RemoveTemp() error {
	return nil
}

// Refuses to open a log for writing.
func (self *sidecarReadBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	return nil, false, errSidecarReadOnly
}

// A key store that is only read.
type sidecarReadKeyStore struct {
	SidecarKeyStore
}

// Fails, as a store that takes no item does.
func (self *sidecarReadKeyStore) PutSecret(name string, value []byte) SidecarKeyStoreStatus {
	return SidecarKeyStoreFailed
}

// Fails, and leaves the item.
func (self *sidecarReadKeyStore) DeleteSecret(name string) SidecarKeyStoreStatus {
	return SidecarKeyStoreFailed
}

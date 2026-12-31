//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The device's kept cloud credential (STORAGE-814 T65): one per stack in the keychain namespace, read back whole, gone
// once deleted, and a record that does not parse is ErrCloudCredentialUnreadable rather than an absent credential.

package sidecar

import (
	"errors"
	"testing"
)

// A credential round-trips, another stack holds none, a deleted one is gone and a corrupt one does not read.
func TestCloudCredentialStoreKeepsOnePerStack(t *testing.T) {
	secrets := newGkmTestSecrets()
	store := NewCloudCredentialStore(secrets)
	stackId := NewId()
	credential := &CloudCredential{Cloud: CloudAws, StackId: stackId, Account: "000000000000", Region: "us-east-2", Identifiers: map[string]string{"role": "ur-role"}}
	if err := store.Put(credential); err != nil {
		t.Fatal(err)
	}
	kept, err := store.Get(stackId)
	if err != nil || kept == nil || kept.Account != credential.Account || kept.Identifiers["role"] != "ur-role" {
		t.Fatalf("kept: %+v, %v", kept, err)
	}
	if other, err := store.Get(NewId()); err != nil || other != nil {
		t.Fatalf("another stack: %+v, %v", other, err)
	}
	if err := secrets.Put(cloudCredentialRecordName(stackId), []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(stackId); !errors.Is(err, ErrCloudCredentialUnreadable) {
		t.Fatalf("a corrupt credential: %v", err)
	}
	if err := store.Delete(stackId); err != nil {
		t.Fatal(err)
	}
	if gone, err := store.Get(stackId); err != nil || gone != nil {
		t.Fatalf("a deleted credential: %+v, %v", gone, err)
	}
}

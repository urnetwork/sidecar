package sidecartest

import (
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// GET /sidecar/signing-key/<hex hash>: 404 for a key that no log of this api names. It answers for every network of
// this api, where api answers for the caller's alone.
func (self *FakeApi) handleSigningKey(writer http.ResponseWriter, request *http.Request) {
	if client, _ := self.requireClient(writer, request); client == nil {
		return
	}
	keyHash, err := hex.DecodeString(request.PathValue("keyHash"))
	if err != nil || len(keyHash) != bridge.SigningKeyHashSize {
		fakeApiRefuse(writer, http.StatusBadRequest, "bad_request", "Invalid key hash.", nil)
		return
	}
	publicKey, err := self.GetSigningKey(request.Context(), [bridge.SigningKeyHashSize]byte(keyHash))
	switch {
	case errors.Is(err, sidecar.ErrSigningKeyUnknown):
		fakeApiRefuse(writer, http.StatusNotFound, "not_found", "No such signing key.", nil)
	case err != nil:
		fakeApiRefuse(writer, http.StatusServiceUnavailable, "unavailable", "The keys are unavailable.", nil)
	default:
		fakeApiWriteJson(writer, http.StatusOK, map[string]any{"signing_key": publicKey})
	}
}

// Has this api hold publicKey, as api holds the key of each device that it let into a log: for a log whose entries another
// FakeApi of the same store took.
func (self *FakeApi) KeepSigningKey(publicKey []byte) error {
	self.stateLock.Lock()
	store := self.configSigningKeysWithLock()
	self.stateLock.Unlock()
	_, err := store.Keep(publicKey)
	return err
}

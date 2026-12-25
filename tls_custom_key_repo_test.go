//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Repos of which one answers err to each read.
type tlsCustomKeyRepoTestStore struct {
	deviceSealStore
	repoId Id
	err    error
}

// Fails for the test's repo while it has an error to give, and otherwise reads.
func (self *tlsCustomKeyRepoTestStore) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	if self.err != nil && repoId == self.repoId {
		return nil, self.err
	}
	return self.deviceSealStore.readFile(ctx, repoId, path, maxByteCount)
}

// An account's key file goes to a secret repo that holds such files alone. A connection's repo is deleted as the person
// disconnects it, and the block set's is shared with whoever receives their mail, so neither takes the key, and a repo
// that is half made or was never made does not end the command.
func TestTlsCustomKeyRepoHoldsAccountKeysAlone(t *testing.T) {
	unformed, unkeyed, keying, deleted := testPlanRepoErrors()
	away, key := errors.New("evs is away"), TlsCustomKeyFilePath("shop.example")
	for _, row := range []struct {
		files []string
		err   error
		takes bool
		fails bool
	}{
		{files: []string{key}, takes: true},
		{files: []string{key, TlsCustomKeyFilePath("other.example")}, takes: true},
		{},
		{files: []string{connectionFileName}},
		{files: []string{calendarLinkFileName}},
		{files: []string{redactionKeyFile}},
		{files: []string{mailBlockFile}},
		{files: []string{connectionFileName, key}},
		{files: []string{mailBlockFile, key}},
		{files: []string{key}, err: unformed},
		{files: []string{key}, err: unkeyed},
		{files: []string{key}, err: keying},
		{files: []string{key}, err: deleted},
		{files: []string{key}, err: errDeviceSealRepoAbandoned},
		{files: []string{key}, err: away, fails: true},
	} {
		world, memberId := newTestDeviceSealWorld(t), NewId()
		device := world.device(&testDeviceSealDeviceArgs{member: &memberId, consented: true})
		repoId := world.newRepo(memberId)
		for _, path := range row.files {
			world.put(repoId, path, []byte("a synthetic record"))
		}
		store := &tlsCustomKeyRepoTestStore{deviceSealStore: device, repoId: repoId, err: row.err}
		taken, err := tlsCustomKeyRepo(t.Context(), store, memberId, DefaultDeviceSealSettings())
		if row.fails != (err != nil) || row.fails && !errors.Is(err, row.err) || row.takes != (taken == repoId) || !row.takes && taken != (Id{}) {
			t.Errorf("of a repo with %v that answers %v, %s was taken: %v", row.files, row.err, taken, err)
		}
	}
}

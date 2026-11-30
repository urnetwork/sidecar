//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The connection store's hooks (§22.4; CONN-M13-04): testHookSecret with each credential as a save takes it, a token
// write takes it and an open opens it, and the barriers around each conditional write of connection.json.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"testing"
)

// Every credential the store takes or opens reaches testHookSecret as connection_credential, and each write of
// connection.json is between oauth_connection.write.before and .after, keyed by its repo's id.
func TestConnectionHooksAtEveryCredentialAndWrite(t *testing.T) {
	_, _, _, desktop := newTestConnectionWorld(t)
	ctx := context.Background()
	token := []byte("a refresh token the privacy harness scans for")
	rotated := []byte("a second refresh token the privacy harness scans for")

	hookLock := sync.Mutex{}
	hooked := [][]byte{}
	barriers := []string{}
	SetTestHooks(&TestHooks{
		Secret: func(kind string, secret []byte) {
			hookLock.Lock()
			defer hookLock.Unlock()
			if kind == connectionCredentialSecretKind {
				hooked = append(hooked, bytes.Clone(secret))
			}
		},
		Barrier: func(name string, key string) {
			hookLock.Lock()
			defer hookLock.Unlock()
			if name == "oauth_connection.write.before" || name == "oauth_connection.write.after" {
				barriers = append(barriers, name+" "+key)
			}
		},
	})
	defer SetTestHooks(nil)

	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", token))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := desktop.store.Open(ctx, entry.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	opened.Clear()
	if _, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
		RepoId: entry.RepoId, ClientId: entry.Connection.Tokens[0].ClientId, Generation: 1, Source: ConnectionTokenSignedIn,
		RefreshToken: rotated,
	}); err != nil {
		t.Fatal(err)
	}
	hookLock.Lock()
	defer hookLock.Unlock()
	if len(hooked) != 3 || !bytes.Equal(hooked[0], token) || !bytes.Equal(hooked[1], token) || !bytes.Equal(hooked[2], rotated) {
		t.Errorf("hooked credentials %q", hooked)
	}
	want := []string{}
	for range 2 {
		want = append(want, "oauth_connection.write.before "+entry.RepoId.String(), "oauth_connection.write.after "+entry.RepoId.String())
	}
	if !slices.Equal(barriers, want) {
		t.Errorf("barriers %v", barriers)
	}
}

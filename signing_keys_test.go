//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A config head of the files given: keys/ files as the admitting device wrote them, or anything a test plants.
type testSigningKeyConfig struct {
	files map[string][]byte
}

func (self *testSigningKeyConfig) ReadFile(path string) ([]byte, error) {
	return bytes.Clone(self.files[path]), nil
}

// api's GET /sidecar/signing-key, standing in until sig-keys-server's route is composed: the keys it holds by hash,
// or what a test plants under a hash, and how many lookups it answered.
type testSigningKeyApi struct {
	stateLock sync.Mutex
	keys      map[[bridge.SigningKeyHashSize]byte][]byte
	asked     int
}

func newTestSigningKeyApi(publicKeys ...[]byte) *testSigningKeyApi {
	api := &testSigningKeyApi{keys: map[[bridge.SigningKeyHashSize]byte][]byte{}}
	for _, publicKey := range publicKeys {
		api.keys[bridge.SigningKeyHash(publicKey)] = publicKey
	}
	return api
}

func (self *testSigningKeyApi) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	publicKey, ok := self.keys[keyHash]
	if !ok {
		return nil, ErrSigningKeyUnknown
	}
	return bytes.Clone(publicKey), nil
}

func (self *testSigningKeyApi) askedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked
}

// A seam key's statement, its key carried or not.
func testSigningKeyStatement(key *bridge.SigningSeamKey, body string, carry bool) *bridge.Signed {
	signedType := bridge.SignedType_SIGNED_SIDECAR_ADMIT
	signed := &bridge.Signed{
		Type:      uint32(signedType),
		Body:      []byte(body),
		Signature: key.Sign(bridge.SignedPurposeAuthority, signedType, []byte(body)),
	}
	if carry {
		signed.PublicKey = key.PublicKey()
	}
	return signed
}

func newTestSigningKeyStore(t *testing.T, args *SigningKeyStoreArgs) *SigningKeyStore {
	t.Helper()
	store, err := NewSigningKeyStore(args)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// A statement carrying its key verifies against the hash and leaves the key kept, so the signer's next statement,
// carrying none, verifies from the store with no lookup; a key with another hash is refused and not kept.
func TestSigningKeyStoreKeepsACarriedKey(t *testing.T) {
	key := bridge.TestSigningKey("keys-store-signer")
	other := bridge.TestSigningKey("keys-store-other")
	api := newTestSigningKeyApi()
	store := newTestSigningKeyStore(t, &SigningKeyStoreArgs{Api: api})
	keyHash := bridge.SigningKeyHash(key.PublicKey())
	ctx := context.Background()

	swapped := testSigningKeyStatement(key, "first", true)
	swapped.PublicKey = other.PublicKey()
	if _, err := store.VerifySigned(ctx, swapped, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedKeyAlgSigning, keyHash); !errors.Is(err, bridge.ErrSignedKey) {
		t.Fatalf("a swapped key: %v", err)
	}
	if _, err := store.Lookup(ctx, bridge.SigningKeyHash(other.PublicKey())); !errors.Is(err, ErrSigningKeyUnknown) {
		t.Fatalf("a refused key was kept: %v", err)
	}

	publicKey, err := store.VerifySigned(ctx, testSigningKeyStatement(key, "first", true), bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedKeyAlgSigning, keyHash)
	if err != nil || !bytes.Equal(publicKey, key.PublicKey()) {
		t.Fatalf("%v", err)
	}
	asked := api.askedCount()
	if _, err := store.VerifySigned(ctx, testSigningKeyStatement(key, "second", false), bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedKeyAlgSigning, keyHash); err != nil {
		t.Fatal(err)
	}
	if api.askedCount() != asked {
		t.Error("a kept key was asked for")
	}
	forged := testSigningKeyStatement(other, "third", false)
	if _, err := store.VerifySigned(ctx, forged, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedKeyAlgSigning, keyHash); !errors.Is(err, bridge.ErrSignedSignature) {
		t.Errorf("another key's signature: %v", err)
	}
}

// A miss reads the config head's keys/<hex hash> before api, and api only when the head holds none; a file or an
// answer whose bytes hash to another key is refused, and nothing refused is kept.
func TestSigningKeyStoreFallsBackToConfigThenApi(t *testing.T) {
	inConfig := bridge.TestSigningKey("keys-store-config")
	atApi := bridge.TestSigningKey("keys-store-api")
	nowhere := bridge.TestSigningKey("keys-store-nowhere")
	path, data, err := ConfigSigningKeyFile(inConfig.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	inConfigHash := bridge.SigningKeyHash(inConfig.PublicKey())
	if path != "keys/"+hex.EncodeToString(inConfigHash[:]) || !configHeadPathKnown(path) {
		t.Fatalf("path %q", path)
	}
	config := &testSigningKeyConfig{files: map[string][]byte{path: data}}
	api := newTestSigningKeyApi(atApi.PublicKey())
	store := newTestSigningKeyStore(t, &SigningKeyStoreArgs{
		Config: func() SigningKeyConfigReader { return config },
		Api:    api,
	})
	ctx := context.Background()

	got, err := store.Lookup(ctx, inConfigHash)
	if err != nil || !bytes.Equal(got, inConfig.PublicKey()) || api.askedCount() != 0 {
		t.Fatalf("from the config: %v, %d asked", err, api.askedCount())
	}
	got, err = store.Lookup(ctx, bridge.SigningKeyHash(atApi.PublicKey()))
	if err != nil || !bytes.Equal(got, atApi.PublicKey()) || api.askedCount() != 1 {
		t.Fatalf("from api: %v, %d asked", err, api.askedCount())
	}
	// both kept: neither is asked again, though both sources forget them
	delete(config.files, path)
	api.keys = map[[bridge.SigningKeyHashSize]byte][]byte{}
	for _, key := range []*bridge.SigningSeamKey{inConfig, atApi} {
		if _, err := store.Lookup(ctx, bridge.SigningKeyHash(key.PublicKey())); err != nil {
			t.Fatal(err)
		}
	}
	if api.askedCount() != 1 {
		t.Errorf("%d asked", api.askedCount())
	}
	if _, err := store.Lookup(ctx, bridge.SigningKeyHash(nowhere.PublicKey())); !errors.Is(err, ErrSigningKeyUnknown) {
		t.Errorf("nowhere: %v", err)
	}

	// another key's bytes under a hash, in the config and at api
	plantedHash := bridge.SigningKeyHash(nowhere.PublicKey())
	config.files[ConfigSigningKeyPath(plantedHash)] = inConfig.PublicKey()
	if _, err := store.Lookup(ctx, plantedHash); !errors.Is(err, ErrSigningKeyMismatch) {
		t.Errorf("a config file of another key: %v", err)
	}
	delete(config.files, ConfigSigningKeyPath(plantedHash))
	api.keys[plantedHash] = atApi.PublicKey()
	if _, err := store.Lookup(ctx, plantedHash); !errors.Is(err, ErrSigningKeyMismatch) {
		t.Errorf("api's answer of another key: %v", err)
	}
	delete(api.keys, plantedHash)
	if _, err := store.Lookup(ctx, plantedHash); !errors.Is(err, ErrSigningKeyUnknown) {
		t.Errorf("a refused key was kept: %v", err)
	}
}

// Keys stay sealed on disk past memory's bound and past the store: a new store over the same network reads them back
// with no lookup, a file whose bytes no longer hash to its name reads as none and goes, and memory never holds more
// than MemoryKeyCount.
func TestSigningKeyStoreKeepsKeysSealedOnDisk(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	disk := instance.Store(&testNetworkId)
	settings := DefaultSidecarSigningKeySettings()
	settings.MemoryKeyCount = 2
	keys := []*bridge.SigningSeamKey{
		bridge.TestSigningKey("keys-store-disk-0"),
		bridge.TestSigningKey("keys-store-disk-1"),
		bridge.TestSigningKey("keys-store-disk-2"),
	}
	store := newTestSigningKeyStore(t, &SigningKeyStoreArgs{Settings: settings, Disk: disk})
	for _, key := range keys {
		if _, err := store.Keep(key.PublicKey()); err != nil {
			t.Fatal(err)
		}
	}
	store.stateLock.Lock()
	held := len(store.memory)
	store.stateLock.Unlock()
	if held != 2 {
		t.Errorf("memory holds %d", held)
	}

	api := newTestSigningKeyApi()
	reopened := newTestSigningKeyStore(t, &SigningKeyStoreArgs{Settings: settings, Disk: disk, Api: api})
	ctx := context.Background()
	for _, key := range keys {
		got, err := reopened.Lookup(ctx, bridge.SigningKeyHash(key.PublicKey()))
		if err != nil || !bytes.Equal(got, key.PublicKey()) {
			t.Fatalf("%v", err)
		}
	}
	if api.askedCount() != 0 {
		t.Errorf("%d asked", api.askedCount())
	}

	// a file of another key under a hash's name
	keysDisk, err := disk.Directory(signingKeysStoreDirectory, signingKeysStoreClass)
	if err != nil {
		t.Fatal(err)
	}
	plantedHash := bridge.SigningKeyHash(bridge.TestSigningKey("keys-store-planted").PublicKey())
	writeStoreFile(t, keysDisk, hex.EncodeToString(plantedHash[:]), keys[0].PublicKey())
	fresh := newTestSigningKeyStore(t, &SigningKeyStoreArgs{Settings: settings, Disk: disk, Api: api})
	if _, err := fresh.Lookup(ctx, plantedHash); !errors.Is(err, ErrSigningKeyUnknown) {
		t.Errorf("a planted file: %v", err)
	}
	if _, err := keysDisk.Open(hex.EncodeToString(plantedHash[:])); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("the planted file stays: %v", err)
	}
}

// Keep refuses bytes of no signing key's length; ConfigSigningKeyFile too; a head holds keys/ only under a lowercase
// 32-byte hex name.
func TestSigningKeyShapes(t *testing.T) {
	store := newTestSigningKeyStore(t, &SigningKeyStoreArgs{})
	if _, err := store.Keep(make([]byte, 33)); !errors.Is(err, ErrSigningKeyMismatch) {
		t.Errorf("keep: %v", err)
	}
	if _, _, err := ConfigSigningKeyFile(make([]byte, 31)); !errors.Is(err, ErrSigningKeyMismatch) {
		t.Errorf("file: %v", err)
	}
	double, err := bridge.NewSigningKey(bytes.Repeat([]byte{7}, bridge.SigningKeySeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Keep(double.PublicKey()); err != nil {
		t.Errorf("a double key: %v", err)
	}
	hash := strings.Repeat("ab", bridge.SigningKeyHashSize)
	for path, known := range map[string]bool{
		"keys/" + hash:                        true,
		"keys/" + strings.ToUpper(hash):       false,
		"keys/" + hash[:62]:                   false,
		"keys/" + hash + "00":                 false,
		"keys/" + hash[:62] + "zz":            false,
		"keys/":                               false,
		"key/" + hash:                         false,
		"keys/" + hash[:32] + "/" + hash[:31]: false,
	} {
		if configHeadPathKnown(path) != known {
			t.Errorf("%q", path)
		}
	}
	if _, err := NewSigningKeyStore(&SigningKeyStoreArgs{Settings: &SidecarSigningKeySettings{}}); !errors.Is(err, errInvalidSettings) {
		t.Errorf("settings: %v", err)
	}
}

// GET /sidecar/signing-key/<hex hash> asks by the lowercase hex hash with the bearer, takes a key that hashes to it,
// and refuses one that does not; a 404 is ErrSigningKeyUnknown.
func TestSidecarApiGetSigningKey(t *testing.T) {
	key := bridge.TestSigningKey("keys-store-route")
	keyHash := bridge.SigningKeyHash(key.PublicKey())
	reply, err := json.Marshal(map[string]string{"signing_key": base64.StdEncoding.EncodeToString(key.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	transport := answerWith(200, string(reply))
	api := newTestSidecarApi(t, transport)
	got, err := api.GetSigningKey(context.Background(), keyHash)
	if err != nil || !bytes.Equal(got, key.PublicKey()) {
		t.Fatalf("%v", err)
	}
	request, _ := transport.onlyRequest(t)
	if request.Method != http.MethodGet || request.URL.String() != "https://api.example/sidecar/signing-key/"+hex.EncodeToString(keyHash[:]) ||
		request.Header.Get("Authorization") == "" {
		t.Errorf("%s %s", request.Method, request.URL)
	}

	otherHash := bridge.SigningKeyHash(bridge.TestSigningKey("keys-store-route-other").PublicKey())
	if _, err := newTestSidecarApi(t, answerWith(200, string(reply))).GetSigningKey(context.Background(), otherHash); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("another key: %v", err)
	}
	if _, err := newTestSidecarApi(t, answerWith(404, `{"code":"not_found"}`)).GetSigningKey(context.Background(), keyHash); !errors.Is(err, ErrSigningKeyUnknown) {
		t.Errorf("404: %v", err)
	}
	if _, err := api.GetSigningKey(context.Background(), [bridge.SigningKeyHashSize]byte{}); !errors.Is(err, ErrSidecarApiArgs) {
		t.Errorf("no hash: %v", err)
	}
}

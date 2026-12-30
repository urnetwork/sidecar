package fill

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The device's key: it does Diffie-Hellman after an unlock, and counts the unlocks.
type testKey struct {
	private *ecdh.PrivateKey
	asked   int
	refuse  error
}

func newTestKey(t testing.TB) *testKey {
	t.Helper()
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{private: private}
}

func (self *testKey) PublicKey() *ecdh.PublicKey { return self.private.PublicKey() }
func (self *testKey) Curve() ecdh.Curve          { return ecdh.P256() }
func (self *testKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	self.asked += 1
	if self.refuse != nil {
		return nil, self.refuse
	}
	return self.private.ECDH(peer)
}

func (self *testKey) point() []byte { return self.private.PublicKey().Bytes() }

func testCopy() *Copy {
	return &Copy{Made: 5, Zone: "acme.root.example", Spares: []string{"otter-4821", "lark-0077"}, Addresses: []string{"news@fern-1200.acme.root.example"}, Logins: []*Login{
		{Id: Id{1}, Title: "Shop", Username: "shop@reed-7012.acme.root.example", Origins: []string{"https://shop.example"}, HasPassword: true, HasTotp: true, Updated: 10,
			Secrets: &Secrets{Password: "synthetic first", Totp: &Totp{Secret: []byte("12345678901234567890"), Algorithm: 1, Digits: 6, Period: 30}}},
		{Id: Id{2}, Title: "Bank", Username: "someone", Origins: []string{"https://bank.example"}, HasPassword: true, Updated: 20,
			Passkey: &LoginPasskey{RpId: "bank.example", Id: Id{7}, UserHandle: []byte("handle"), UserName: "someone"},
			Secrets: &Secrets{Password: "synthetic second", PasskeyKey: bytes.Repeat([]byte{3}, 32)}},
	}}
}

func TestACopyOpensOnceWithTheDevicesKey(t *testing.T) {
	fillKey, appKey, stampKey := newTestKey(t), newTestKey(t), bytes.Repeat([]byte{9}, StampKeyByteCount)
	keys := &Keys{Fill: fillKey.point(), App: appKey.point()}
	file, err := SealCopy(testCopy(), keys, DefaultCopySettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Shop", "shop.example", "someone", "synthetic", "otter-4821"} {
		if bytes.Contains(file, []byte(name)) {
			t.Fatalf("%q can be read without the key", name)
		}
	}
	if _, err := OpenCopy(bytes.NewReader(file), stampKey, fillKey, DefaultCopySettings()); !errors.Is(err, ErrCopyForeign) || fillKey.asked != 0 {
		t.Fatalf("a copy that nobody stamped: %v, asked %d times", err, fillKey.asked)
	}
	if err := StampCopy(file, stampKey); err != nil {
		t.Fatal(err)
	}
	opened, err := OpenCopy(bytes.NewReader(file), stampKey, fillKey, DefaultCopySettings())
	if err != nil {
		t.Fatal(err)
	}
	if len(opened.Logins) != 2 || opened.Logins[0].Title != "Bank" || opened.Logins[1].Origins[0] != "https://shop.example" || opened.Logins[0].Secrets != nil ||
		!slices.Equal(opened.Spares, []string{"otter-4821", "lark-0077"}) || opened.Zone != "acme.root.example" {
		t.Fatal("the copy lost something")
	}
	secrets, err := opened.Secrets(opened.Logins[1])
	if err != nil || secrets.Password != "synthetic first" || secrets.Totp.Period != 30 {
		t.Fatalf("the first login's secrets: %v", err)
	}
	secrets, err = opened.Secrets(opened.Logins[0])
	if err != nil || secrets.Password != "synthetic second" || len(secrets.PasskeyKey) != 32 {
		t.Fatalf("the second login's secrets: %v", err)
	}
	if fillKey.asked != 1 {
		t.Fatalf("asked %d times for one unlock", fillKey.asked)
	}
	login := opened.Logins[0]
	opened.Close()
	if _, err := opened.Secrets(login); err == nil {
		t.Fatal("a closed copy still opens secrets")
	}

	// the person's no is told as it is
	refused := errors.New("not unlocked")
	fillKey.refuse = refused
	if _, err := OpenCopy(bytes.NewReader(file), stampKey, fillKey, DefaultCopySettings()); !errors.Is(err, refused) {
		t.Fatalf("a refused unlock: %v", err)
	}
	fillKey.refuse = nil
	if _, err := OpenCopy(bytes.NewReader(file), stampKey, newTestKey(t), DefaultCopySettings()); !errors.Is(err, ErrCopyOtherKey) {
		t.Fatalf("another key: %v", err)
	}
}

// Every byte of a copy is held by the stamp or by a seal.
func TestAChangedCopyDoesNotOpen(t *testing.T) {
	fillKey, appKey, stampKey := newTestKey(t), newTestKey(t), bytes.Repeat([]byte{9}, StampKeyByteCount)
	file, err := SealCopy(testCopy(), &Keys{Fill: fillKey.point(), App: appKey.point()}, DefaultCopySettings())
	if err != nil {
		t.Fatal(err)
	}
	if err := StampCopy(file, stampKey); err != nil {
		t.Fatal(err)
	}
	open := func(content []byte) error {
		opened, err := OpenCopy(bytes.NewReader(content), stampKey, fillKey, DefaultCopySettings())
		if err != nil {
			return err
		}
		for _, login := range opened.Logins {
			if _, err := opened.Secrets(login); err != nil {
				return err
			}
		}
		return nil
	}
	if err := open(file); err != nil {
		t.Fatal(err)
	}
	for index := range file {
		changed := bytes.Clone(file)
		changed[index] ^= 1
		if open(changed) == nil {
			t.Fatalf("byte %d of %d can be changed", index, len(file))
		}
	}
	for _, length := range []int{0, 7, copyHeadByteCount - 1, copyHeadByteCount, len(file) - 1} {
		if open(file[:length]) == nil {
			t.Fatalf("a copy cut to %d bytes opens", length)
		}
	}
}

func TestACopyIsBounded(t *testing.T) {
	fillKey, appKey := newTestKey(t), newTestKey(t)
	keys := &Keys{Fill: fillKey.point(), App: appKey.point()}
	settings := DefaultCopySettings()
	settings.MaxLoginCount = 1
	file, err := SealCopy(testCopy(), keys, settings)
	if err != nil {
		t.Fatal(err)
	}
	stampKey := bytes.Repeat([]byte{9}, StampKeyByteCount)
	StampCopy(file, stampKey)
	opened, err := OpenCopy(bytes.NewReader(file), stampKey, fillKey, settings)
	if err != nil || len(opened.Logins) != 1 || !opened.More || opened.Logins[0].Title != "Bank" {
		t.Fatalf("the logins changed last are not the ones it keeps: %v", err)
	}
	settings.MaxIndexByteCount = 10
	if _, err := SealCopy(testCopy(), keys, settings); !errors.Is(err, ErrCopyTooLarge) {
		t.Fatalf("an index past the bound: %v", err)
	}
	if _, err := SealCopy(testCopy(), &Keys{Fill: keys.Fill}, DefaultCopySettings()); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("no key of the app: %v", err)
	}
}

func TestTheStoreSavesAndFillsWhatWasSaved(t *testing.T) {
	fillKey, appKey := newTestKey(t), newTestKey(t)
	store := NewStore(filepath.Join(t.TempDir(), "fill"), bytes.Repeat([]byte{9}, StampKeyByteCount))
	if _, _, err := store.Open(fillKey); !errors.Is(err, ErrCopyAbsent) {
		t.Fatalf("no copy: %v", err)
	}
	if err := store.Save(&Saved{Id: Id{40}, Made: 1, Address: "a@b.example"}); !errors.Is(err, ErrCopyAbsent) {
		t.Fatalf("saved with nobody to read it: %v", err)
	}
	file, err := SealCopy(testCopy(), &Keys{Fill: fillKey.point(), App: appKey.point()}, DefaultCopySettings())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteCopy(file); err != nil {
		t.Fatal(err)
	}
	passkey, err := NewPasskey()
	if err != nil {
		t.Fatal(err)
	}
	for _, saved := range []*Saved{
		{Id: Id{41}, Made: 30, Origin: "https://new.example", Username: "new@otter-4821.acme.root.example", Address: "new@otter-4821.acme.root.example", Spare: "otter-4821", Password: "synthetic third"},
		{Id: Id{42}, Made: 31, Origin: "https://shop.example", Username: "shop@reed-7012.acme.root.example", Password: "synthetic fourth"},
		{Id: Id{43}, Made: 32, LoginId: Id{1}, Passkey: &SavedPasskey{LoginPasskey: LoginPasskey{RpId: "shop.example", Id: passkey.Id, UserHandle: []byte("h")}, PrivateKey: passkey.PrivateKey}},
		{Id: Id{44}, Made: 3, LoginId: Id{2}, Password: "older than the vault's"},
		{Id: Id{45}, Made: 33, LoginId: Id{99}, Password: "of a login that is gone"},
	} {
		if err := store.Save(saved); err != nil {
			t.Fatal(err)
		}
	}
	if fillKey.asked+appKey.asked != 0 {
		t.Fatal("saving asked for an unlock")
	}
	for _, name := range []string{"new.example", "synthetic", "otter-4821"} {
		filepath.WalkDir(store.Dir, func(path string, entry os.DirEntry, err error) error {
			if content, readErr := os.ReadFile(path); readErr == nil && bytes.Contains(content, []byte(name)) {
				t.Errorf("%q can be read in %s", name, entry.Name())
			}
			return err
		})
	}
	opened, done, err := store.Open(fillKey)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	byTitle := map[string]*Login{}
	for _, login := range opened.Logins {
		byTitle[login.Title] = login
	}
	if len(opened.Logins) != 3 || !slices.Equal(opened.Spares, []string{"lark-0077"}) || opened.Addresses[0] != "new@otter-4821.acme.root.example" {
		t.Fatalf("%d logins, spares %q, addresses %q", len(opened.Logins), opened.Spares, opened.Addresses)
	}
	for title, want := range map[string]string{"new.example": "synthetic third", "Shop": "synthetic fourth", "Bank": "synthetic second"} {
		if secrets, err := opened.Secrets(byTitle[title]); err != nil || secrets.Password != want {
			t.Errorf("%s: the wrong password, %v", title, err)
		}
	}
	if shop := byTitle["Shop"]; shop.Passkey == nil || shop.Secrets.Totp == nil || !bytes.Equal(shop.Secrets.PasskeyKey, passkey.PrivateKey) {
		t.Error("a saved passkey or the code of its login is gone")
	}

	// the app's side: its own key alone, each item once
	ids := store.SavedIds()
	if len(ids) != 5 {
		t.Fatalf("%d items wait", len(ids))
	}
	saved, err := store.ReadSaved(Id{41}, appKey)
	if err != nil || saved.Password != "synthetic third" || saved.Spare != "otter-4821" {
		t.Fatalf("the app can't read what was saved: %v", err)
	}
	if _, err := store.ReadSaved(Id{41}, fillKey); err == nil {
		t.Fatal("the helper's key opens the app's seal")
	}
	if err := store.DropSaved(Id{41}); err != nil {
		t.Fatal(err)
	}
	if err := store.DropSaved(Id{41}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.Dir, storeSavedName, Id{42}.String())
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for index := range content {
		changed := bytes.Clone(content)
		changed[index] ^= 1
		if _, err := OpenSavedForApp(changed, store.StampKey, appKey, store.Saved); err == nil {
			t.Fatalf("byte %d of an item can be changed", index)
		}
	}
	store.Saved.MaxCount = 4
	if err := store.Save(&Saved{Id: Id{46}, Made: 1, Address: "a@b.example"}); !errors.Is(err, ErrSavedFull) {
		t.Fatalf("one item too many: %v", err)
	}
	if err := store.EraseCopy(); err != nil {
		t.Fatal(err)
	}
	if store.HasCopy() || len(store.SavedIds()) != 4 {
		t.Fatalf("erasing the copy leaves %d items", len(store.SavedIds()))
	}
}

// One person's things are never the next one's: the copy goes, and what they saved waits for them alone.
func TestTheStoreHasOneOwner(t *testing.T) {
	fillKey, appKey := newTestKey(t), newTestKey(t)
	store := NewStore(filepath.Join(t.TempDir(), "fill"), bytes.Repeat([]byte{9}, StampKeyByteCount))
	take := func(owner string) {
		t.Helper()
		if err := store.SetOwner(owner); err != nil {
			t.Fatal(err)
		}
		if mine, err := store.IsOwner(owner); err != nil || !mine {
			t.Fatalf("%q does not own the store: %v", owner, err)
		}
	}
	save := func(id Id) {
		t.Helper()
		file, err := SealCopy(testCopy(), &Keys{Fill: fillKey.point(), App: appKey.point()}, DefaultCopySettings())
		if err == nil {
			err = store.WriteCopy(file)
		}
		if err == nil {
			err = store.Save(&Saved{Id: id, Made: 1, Address: "a@b.example"})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	take("")
	if store.HasCopy() || store.HasSaved() {
		t.Fatal("an empty store holds something")
	}
	take("first")
	save(Id{1})
	take("first")
	if !store.HasCopy() || len(store.SavedIds()) != 1 {
		t.Fatal("the owner's things went as they came back")
	}
	take("second")
	if store.HasCopy() || len(store.SavedIds()) != 0 || !store.HasSaved() {
		t.Fatal("the next person has the first one's things")
	}
	save(Id{2})
	take("")
	if store.HasCopy() || len(store.SavedIds()) != 0 {
		t.Fatal("things of somebody who left stay in the open")
	}
	take("first")
	if ids := store.SavedIds(); !slices.Equal(ids, []Id{{1}}) {
		t.Fatalf("back again, the first person finds %d items", len(ids))
	}
	// the vault took what the first one saved, and only the second one's item still waits
	if err := store.DropSaved(Id{1}); err != nil {
		t.Fatal(err)
	}
	take("")
	if left, err := os.ReadDir(filepath.Join(store.Dir, storeLeftName)); err != nil || len(left) != 1 || !store.HasSaved() {
		t.Fatalf("%d people's things wait: %v", len(left), err)
	}
	take("first")
	filepath.WalkDir(store.Dir, func(path string, entry os.DirEntry, err error) error {
		if content, readErr := os.ReadFile(path); strings.Contains(path, "second") || readErr == nil && (string(content) == "first" || string(content) == "second") {
			t.Errorf("%s names its owner", entry.Name())
		}
		return err
	})
	if err := os.WriteFile(filepath.Join(store.Dir, "other"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"second", "second", "first", ""} {
		if err := store.EraseOwner(owner); err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := os.ReadDir(store.Dir); store.HasSaved() || len(left) != 1 || left[0].Name() != "other" {
		t.Fatalf("%d files after the erasing", len(left))
	}
	// what can't be read is nobody's to erase
	if err := os.Mkdir(filepath.Join(store.Dir, storeOwnerName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOwner("third"); err == nil {
		t.Fatal("took a store whose owner can't be read")
	}
}

func TestSavedNamesWhatItIs(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for name, saved := range map[string]*Saved{
		"none": nil, "no id": {Password: "p"}, "nothing in it": {Id: Id{1}}, "an open site": {Id: Id{1}, Origin: "http://shop.example", Password: "p"},
		"a passkey of a suffix":      {Id: Id{1}, Passkey: &SavedPasskey{LoginPasskey: LoginPasskey{RpId: "com", Id: Id{1}, UserHandle: key}, PrivateKey: key}},
		"a passkey without its key":  {Id: Id{1}, Passkey: &SavedPasskey{LoginPasskey: LoginPasskey{RpId: "shop.example", Id: Id{1}, UserHandle: key}}},
		"a passkey without a handle": {Id: Id{1}, Passkey: &SavedPasskey{LoginPasskey: LoginPasskey{RpId: "shop.example", Id: Id{1}}, PrivateKey: key}},
	} {
		if !errors.Is(saved.Check(), ErrSavedInvalid) {
			t.Errorf("%s is taken", name)
		}
	}
}

// What the system's own list shows before an unlock names no account.
func TestIdentitiesNameNobody(t *testing.T) {
	logins := testCopy().Logins
	identities := Identities(logins, "acme.root.example")
	kinds := map[string]int{}
	for _, identity := range identities {
		kinds[identity.Kind] += 1
		if identity.Label != "" {
			t.Errorf("the only login of its site has the label %q", identity.Label)
		}
	}
	if kinds[IdentityPassword] != 2 || kinds[IdentityCode] != 1 || kinds[IdentityPasskey] != 1 {
		t.Errorf("identities %v", kinds)
	}
	logins = append(logins,
		&Login{Id: Id{3}, Username: "somebody@mail.example", Origins: []string{"https://shop.example"}, HasPassword: true},
		&Login{Id: Id{4}, Username: "something", Origins: []string{"https://shop.example"}, HasPassword: true})
	labels := []string{}
	for _, identity := range Identities(logins, "acme.root.example") {
		if identity.Kind == IdentityPassword && identity.Origin == "https://shop.example" {
			labels = append(labels, identity.Label)
		}
	}
	if !slices.Equal(labels, []string{"reed-7012", "so…", "so… 2"}) {
		t.Errorf("labels %q", labels)
	}
	raw, err := json.Marshal(Identities(logins, "acme.root.example"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"somebody", "someone", "something", "synthetic", "Shop"} {
		if bytes.Contains(raw, []byte(name)) {
			t.Errorf("%q is told before the unlock", name)
		}
	}
}

// Nothing waits any more once the app has the last item, also of somebody who leaves then.
func TestAnEmptyStoreHoldsNothingBack(t *testing.T) {
	fillKey, appKey := newTestKey(t), newTestKey(t)
	store := NewStore(filepath.Join(t.TempDir(), "fill"), bytes.Repeat([]byte{9}, StampKeyByteCount))
	file, err := SealCopy(testCopy(), &Keys{Fill: fillKey.point(), App: appKey.point()}, DefaultCopySettings())
	for _, step := range []func() error{
		func() error { return err },
		func() error { return store.SetOwner("first") },
		func() error { return store.WriteCopy(file) },
		func() error { return store.Save(&Saved{Id: Id{1}, Made: 1, Address: "a@b.example"}) },
		func() error { return store.DropSaved(Id{1}) },
		func() error { return store.SetOwner("") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	if store.HasSaved() {
		t.Fatal("an empty folder waits for the app")
	}
}

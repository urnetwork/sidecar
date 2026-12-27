//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The git-lfs store's daily prune (EVS2-M10-28; FS-73's prune clauses on T2 with a fake clock): an object past N that
// no tip and no recent commit requires removed, a required one and a young one kept; a device missing a ref's tip
// refusing; a touch racing the prune winning at path-level CAS and the rerun keeping the object; two devices pruning
// at once, the second losing harmlessly; and the settings file: absent, 0, under 7 and as written, its write held to
// 7 to 365, versions no admin signed passed over, and a window that cannot be told, as where versions stand and none is
// an admin's, removing nothing; the device's own refusals before each removal; and the window's pushes.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// A prune's world: the store's stand-in evs, a bare repository, and one ref whose tip the device holds.
type evsTestPrune struct {
	lfs  *evsTestLfsStore
	repo *evsTestLfsRepo
	tip  *EvsGitOid
	// What the window's pushes introduced.
	pushed []EvsGitOid
}

func newEvsTestPrune(t *testing.T) *evsTestPrune {
	return &evsTestPrune{lfs: newEvsTestLfsStore(t), repo: newEvsTestLfsRepo(t)}
}

// The prune's args over the world's one ref.
func (self *evsTestPrune) args() *EvsLfsPruneArgs {
	return &EvsLfsPruneArgs{
		Store: self.lfs.store,
		Git:   self.repo.lfs(),
		Tips: func(ctx context.Context) ([]*EvsLfsPruneTip, error) {
			return []*EvsLfsPruneTip{{RefName: []byte("refs/heads/main"), Version: 1, Tip: self.tip}}, nil
		},
		PushedSince: func(context.Context, []*EvsLfsPruneTip, time.Time) ([]EvsGitOid, error) { return self.pushed, nil },
		IsAdmin:     evsTestLfsAdmin(true),
	}
}

func (self *evsTestPrune) clock() *evsTestClock {
	return self.lfs.writer.test.clock
}

// Stores content, returning its oid.
func (self *evsTestPrune) put(t *testing.T, content []byte) EvsLfsOid {
	t.Helper()
	_, oid := evsTestLfsPointerOf(content)
	if _, err := self.lfs.put(t, oid, content); err != nil {
		t.Fatal(err)
	}
	return oid
}

// Whether the store holds oid now.
func (self *evsTestPrune) present(t *testing.T, oid EvsLfsOid) bool {
	t.Helper()
	objects, err := self.lfs.store.Newest(context.Background(), []EvsLfsOid{oid}, true)
	if err != nil {
		t.Fatal(err)
	}
	return objects[0].Present()
}

// Objects past N that nothing requires go; a tip's object and a young one stay.
func TestEvsLfsPruneRemovesOldUnrequiredObjects(t *testing.T) {
	prune := newEvsTestPrune(t)
	required := prune.put(t, []byte("required object"))
	old := prune.put(t, []byte("old object"))
	pointer, _ := evsTestLfsPointerOf([]byte("required object"))
	tip := prune.repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "required.bin": pointer})
	prune.tip = &tip
	prune.clock().advance(31 * 24 * time.Hour)
	young := prune.put(t, []byte("young object"))
	result, err := EvsLfsPrune(context.Background(), prune.args())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Removed) != 1 || result.Removed[0] != old || result.RequiredCount != 1 || result.YoungCount != 1 || result.Window != 30*24*time.Hour {
		t.Fatalf("the prune: %+v", result)
	}
	if prune.present(t, old) || !prune.present(t, required) || !prune.present(t, young) {
		t.Fatal("the prune removed what it should keep, or kept what it should remove")
	}
}

// A device missing a ref's tip refuses, removing nothing: a tip it cannot see could need an object.
func TestEvsLfsPruneRefusesOnADeviceMissingARef(t *testing.T) {
	prune := newEvsTestPrune(t)
	old := prune.put(t, []byte("old object"))
	prune.clock().advance(31 * 24 * time.Hour)
	_, err := EvsLfsPrune(context.Background(), prune.args())
	if !errors.Is(err, ErrEvsLfsPruneRefMissing) {
		t.Fatalf("a device missing a ref's tip: %v", err)
	}
	if !prune.present(t, old) {
		t.Fatal("a refused prune removed an object")
	}
}

// A git push's touch racing the prune, between its read and its removal: the removal fails path-level CAS, the rerun
// reads the object fresh, and it stays.
func TestEvsLfsPruneLosesToARacingTouch(t *testing.T) {
	prune := newEvsTestPrune(t)
	raced := prune.put(t, []byte("raced object"))
	tip := prune.repo.commit(map[string]string{"plain.txt": "no pointer"})
	prune.tip = &tip
	prune.clock().advance(31 * 24 * time.Hour)
	args := prune.args()
	touched := false
	args.beforeRemove = func(ctx context.Context) {
		if touched {
			return
		}
		touched = true
		// another device's touch, on the version it read before the prune's removal
		other := NewEvsLfsStore(prune.lfs.writer.repo)
		objects, err := other.Newest(ctx, []EvsLfsOid{raced}, true)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := other.Touch(ctx, objects); err != nil {
			t.Error(err)
		}
	}
	result, err := EvsLfsPrune(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if result.RerunCount != 1 || len(result.Removed) != 0 || !prune.present(t, raced) {
		t.Fatalf("a touch racing the prune: %+v", result)
	}
}

// Two devices pruning at once: the second's removal lands first, the first's loses CAS and its rerun finds nothing.
func TestEvsLfsPruneTwoDevicesAtOnce(t *testing.T) {
	prune := newEvsTestPrune(t)
	old := prune.put(t, []byte("old object"))
	tip := prune.repo.commit(map[string]string{"plain.txt": "no pointer"})
	prune.tip = &tip
	prune.clock().advance(31 * 24 * time.Hour)
	first := prune.args()
	ran := false
	first.beforeRemove = func(ctx context.Context) {
		if ran {
			return
		}
		ran = true
		second := prune.args()
		second.Store = NewEvsLfsStore(prune.lfs.writer.repo)
		if _, err := EvsLfsPrune(ctx, second); err != nil {
			t.Error(err)
		}
	}
	result, err := EvsLfsPrune(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	if result.RerunCount != 1 || len(result.Removed) != 0 || prune.present(t, old) {
		t.Fatalf("two prunes at once: %+v", result)
	}
}

// The settings file's window: absent 30 days, under 7 read as 7, as written from 7; its write held to 7 to 365; a
// version no admin signed passed over with an alarm, the newest version an admin signed standing; and with none an
// admin signed, no window, each version alarming.
func TestEvsLfsWindowFromItsSettingsFile(t *testing.T) {
	settings := DefaultEvsSettings()
	for _, c := range []struct {
		days uint32
		want time.Duration
	}{
		{days: 0, want: 30 * 24 * time.Hour},
		{days: 3, want: 7 * 24 * time.Hour},
		{days: 7, want: 7 * 24 * time.Hour},
		{days: 90, want: 90 * 24 * time.Hour},
	} {
		decoded, err := DecodeEvsLfsSettings(EncodeEvsLfsSettings(c.days))
		if err != nil || decoded != c.days {
			t.Fatalf("window_days %d round-tripped as %d: %v", c.days, decoded, err)
		}
		if got := EvsLfsWindow(decoded, settings); got != c.want {
			t.Errorf("window_days %d reads %s, want %s", c.days, got, c.want)
		}
	}
	prune := newEvsTestPrune(t)
	ctx := context.Background()
	store := prune.lfs.store
	if window, err := store.Window(ctx, nil, nil); err != nil || window != 30*24*time.Hour {
		t.Fatalf("no settings file: %s, %v", window, err)
	}
	for _, days := range []uint32{5, 366} {
		if _, err := store.SetWindow(ctx, days); !errors.Is(err, ErrEvsLfsWindowInvalid) {
			t.Fatalf("a window of %d days: %v", days, err)
		}
	}
	prune.lfs.writer.server.know(EvsLfsSettingsPath)
	if _, err := store.SetWindow(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if window, err := store.Window(ctx, evsTestLfsAdmin(true), nil); err != nil || window != 10*24*time.Hour {
		t.Fatalf("a window of 10 days written: %s, %v", window, err)
	}
	alarms := 0
	window, err := store.Window(ctx, evsTestLfsAdmin(false), func(error) { alarms += 1 })
	if !errors.Is(err, ErrEvsLfsWindowUnsure) || window != 0 || alarms != 1 {
		t.Fatalf("a version no admin signed: %s, %d alarms, %v", window, alarms, err)
	}
	// the signer loses admin, then writes 20 days: that version is passed over and the 10 days it wrote as an admin
	// stand
	writer := prune.lfs.writer
	demotedAt := writer.world.config.Pin().GetVersion() + 5
	writer.world.config.setPin(demotedAt)
	if _, err := store.SetWindow(ctx, 20); err != nil {
		t.Fatal(err)
	}
	heldAdmin := func(signerId Id, authPosition uint64) (bool, error) { return authPosition < demotedAt, nil }
	alarms = 0
	window, err = store.Window(ctx, heldAdmin, func(error) { alarms += 1 })
	if err != nil || window != 10*24*time.Hour || alarms != 1 {
		t.Fatalf("a version past its signer's admin over 10 days an admin wrote: %s, %d alarms, %v", window, alarms, err)
	}
	alarms = 0
	window, err = store.Window(ctx, evsTestLfsAdmin(false), func(error) { alarms += 1 })
	if !errors.Is(err, ErrEvsLfsWindowUnsure) || window != 0 || alarms != 2 {
		t.Fatalf("two versions no admin signed: %s, %d alarms, %v", window, alarms, err)
	}
	// a removal no admin signed is passed over too, and an admin's own is the default again
	remove := func() {
		t.Helper()
		write := &EvsPathWrite{Path: EvsLfsSettingsPath, Remove: true, Options: &EvsWriteOptions{Reserved: EvsReservedLfs, Versioning: EvsVersioningOn}}
		if _, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}}); err != nil {
			t.Fatal(err)
		}
	}
	remove()
	if window, err := store.Window(ctx, heldAdmin, nil); err != nil || window != 10*24*time.Hour {
		t.Fatalf("a removal no admin signed over 10 days an admin wrote: %s, %v", window, err)
	}
	if window, err := store.Window(ctx, evsTestLfsAdmin(true), nil); err != nil || window != 30*24*time.Hour {
		t.Fatalf("an admin's removal: %s, %v", window, err)
	}
}

// A window that cannot be told is no window: a signer whose standing at its push is not known, a file that does not
// parse, and a history cut short before a version an admin signed each answer ErrEvsLfsWindowUnsure, and a prune over
// each removes nothing. An admin's next write settles it.
func TestEvsLfsWindowUnsureRemovesNothing(t *testing.T) {
	prune := newEvsTestPrune(t)
	ctx := context.Background()
	store := prune.lfs.store
	old := prune.put(t, []byte("old object"))
	tip := prune.repo.commit(map[string]string{"plain.txt": "no pointer"})
	prune.tip = &tip
	prune.lfs.writer.server.know(EvsLfsSettingsPath)
	if _, err := store.SetWindow(ctx, 10); err != nil {
		t.Fatal(err)
	}
	prune.clock().advance(31 * 24 * time.Hour)
	refused := func(what string, isAdmin EvsLfsAdminFunction) {
		t.Helper()
		if window, err := store.Window(ctx, isAdmin, nil); !errors.Is(err, ErrEvsLfsWindowUnsure) {
			t.Fatalf("%s: the window reads %s, %v", what, window, err)
		}
		args := prune.args()
		args.IsAdmin = isAdmin
		if result, err := EvsLfsPrune(ctx, args); !errors.Is(err, ErrEvsLfsWindowUnsure) || len(result.Removed) != 0 || !prune.present(t, old) {
			t.Fatalf("%s: the prune answered %+v, %v", what, result, err)
		}
	}
	refused("a signer whose rows are gone", func(Id, uint64) (bool, error) { return false, ErrGkmAuthNotRetained })
	versionCount, readCount := store.settings.HistoryVersionCount, store.settings.LfsSettingsVersionMaxCount
	store.settings.HistoryVersionCount, store.settings.LfsSettingsVersionMaxCount = 1, 1
	if _, err := store.SetWindow(ctx, 20); err != nil {
		t.Fatal(err)
	}
	refused("a history cut short before an admin's version", evsTestLfsAdmin(false))
	store.settings.HistoryVersionCount, store.settings.LfsSettingsVersionMaxCount = versionCount, readCount
	write := &EvsPathWrite{
		Path: EvsLfsSettingsPath, Content: bytes.NewReader([]byte("no settings")),
		Options: &EvsWriteOptions{Reserved: EvsReservedLfs, Versioning: EvsVersioningOn},
	}
	if _, err := prune.lfs.writer.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}}); err != nil {
		t.Fatal(err)
	}
	refused("a file that does not parse", evsTestLfsAdmin(true))
	if _, err := store.SetWindow(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if result, err := EvsLfsPrune(ctx, prune.args()); err != nil || len(result.Removed) != 1 || prune.present(t, old) {
		t.Fatalf("after an admin set it again: %+v, %v", result, err)
	}
}

// A reason not to run is asked at the start and again before each push that removes: given at the start nothing is
// read or removed, and given after the first push what is left stays, the result still counting what went.
func TestEvsLfsPruneAsksItsRefusalBeforeEachRemoval(t *testing.T) {
	prune := newEvsTestPrune(t)
	ctx := context.Background()
	oids := []EvsLfsOid{}
	for _, content := range []string{"old one", "old two", "old three"} {
		oids = append(oids, prune.put(t, []byte(content)))
	}
	tip := prune.repo.commit(map[string]string{"plain.txt": "no pointer"})
	prune.tip = &tip
	prune.clock().advance(31 * 24 * time.Hour)
	prune.lfs.store.settings.LfsPruneRemoveCount = 1
	standing := func() int {
		count := 0
		for _, oid := range oids {
			if prune.present(t, oid) {
				count += 1
			}
		}
		return count
	}
	refusal := errors.New("the device's own reason")
	for _, c := range []struct {
		// The asks answered nil before the refusal.
		asked int
		left  int
	}{
		{asked: 0, left: 3},
		{asked: 1, left: 3},
		{asked: 2, left: 2},
	} {
		args := prune.args()
		count := 0
		args.Refuse = func(context.Context) error {
			count += 1
			if c.asked < count {
				return refusal
			}
			return nil
		}
		result, err := EvsLfsPrune(ctx, args)
		if !errors.Is(err, refusal) || len(result.Removed) != 3-c.left || standing() != c.left {
			t.Fatalf("refused after %d asks: %+v, %v, %d objects left", c.asked, result, err, standing())
		}
	}
	result, err := EvsLfsPrune(ctx, prune.args())
	if err != nil || len(result.Removed) != 2 || result.RemovedByteCount <= 0 || standing() != 0 {
		t.Fatalf("without a refusal: %+v, %v", result, err)
	}
}

// What a commit pushed within the window requires stays though no tip reaches it, and pushes that cannot be read end
// the prune with nothing removed; so does a prune with a part missing.
func TestEvsLfsPruneKeepsWhatThePushesOfTheWindowNeed(t *testing.T) {
	prune := newEvsTestPrune(t)
	ctx := context.Background()
	content := []byte("pushed lately")
	pushed := prune.put(t, content)
	old := prune.put(t, []byte("old object"))
	pointer, _ := evsTestLfsPointerOf(content)
	commit := prune.repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "late.bin": pointer})
	tip := prune.repo.commit(map[string]string{"plain.txt": "no pointer"})
	prune.tip, prune.pushed = &tip, []EvsGitOid{commit}
	prune.clock().advance(31 * 24 * time.Hour)
	unread := errors.New("a log that does not read")
	args := prune.args()
	args.PushedSince = func(context.Context, []*EvsLfsPruneTip, time.Time) ([]EvsGitOid, error) { return nil, unread }
	if result, err := EvsLfsPrune(ctx, args); !errors.Is(err, unread) || len(result.Removed) != 0 || !prune.present(t, old) {
		t.Fatalf("pushes that do not read: %+v, %v", result, err)
	}
	for _, change := range []func(args *EvsLfsPruneArgs){
		func(args *EvsLfsPruneArgs) { args.PushedSince = nil },
		func(args *EvsLfsPruneArgs) { args.IsAdmin = nil },
		func(args *EvsLfsPruneArgs) { args.Tips = nil },
	} {
		args := prune.args()
		change(args)
		if _, err := EvsLfsPrune(ctx, args); !errors.Is(err, errInvalidSettings) || !prune.present(t, old) {
			t.Fatalf("a prune with a part missing: %v", err)
		}
	}
	result, err := EvsLfsPrune(ctx, prune.args())
	if err != nil || len(result.Removed) != 1 || result.Removed[0] != old || result.RequiredCount != 1 || !prune.present(t, pushed) {
		t.Fatalf("the window's push: %+v, %v", result, err)
	}
}

// An admin's window of 90 days under versions a writer without admin left, more than one history lists, its removal of
// the file among them: the 90 days stand, and an object 40 days old stays. Past the versions a prune reads, and over an
// admin's version that does not decode, it removes nothing; an admin's own removal sets 30 days again.
func TestEvsLfsPruneKeepsWhatAnAdminsWindowKeeps(t *testing.T) {
	prune := newEvsTestPrune(t)
	ctx := context.Background()
	store := prune.lfs.store
	settings := *store.settings
	settings.HistoryVersionCount, settings.LfsSettingsVersionMaxCount = 5, 40
	store.settings, store.repo.client.settings = &settings, &settings
	old := prune.put(t, []byte("an object nothing requires now"))
	pointer, _ := evsTestLfsPointerOf([]byte("required object"))
	prune.put(t, []byte("required object"))
	tip := prune.repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "required.bin": pointer})
	prune.tip = &tip
	prune.lfs.writer.server.know(EvsLfsSettingsPath)
	if _, err := store.SetWindow(ctx, 90); err != nil {
		t.Fatal(err)
	}
	config := prune.lfs.writer.world.config
	demotedAt := config.Pin().GetVersion() + 5
	config.setPin(demotedAt)
	prune.clock().advance(40 * 24 * time.Hour)
	heldAdmin := func(signerId Id, authPosition uint64) (bool, error) { return authPosition < demotedAt, nil }
	alarms := 0
	args := prune.args()
	args.IsAdmin, args.Alarm = heldAdmin, func(error) { alarms += 1 }
	write := func(content []byte) {
		t.Helper()
		write := &EvsPathWrite{Path: EvsLfsSettingsPath, Remove: content == nil, Options: &EvsWriteOptions{Reserved: EvsReservedLfs, Versioning: EvsVersioningOn}}
		if content != nil {
			write.Content = bytes.NewReader(content)
		}
		if _, err := store.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(label string, window time.Duration, isUnknown bool) {
		t.Helper()
		result, err := EvsLfsPrune(ctx, args)
		if isUnknown != errors.Is(err, ErrEvsLfsWindowUnsure) || (!isUnknown && err != nil) || result.Window != window {
			t.Fatalf("%s: a window of %s, %v", label, result.Window, err)
		}
		if !prune.present(t, old) {
			t.Fatalf("%s: the prune removed the object", label)
		}
	}
	for range 11 {
		write(EncodeEvsLfsSettings(7))
	}
	check("under eleven versions no admin signed", 90*24*time.Hour, false)
	if alarms != 11 {
		t.Errorf("%d alarms", alarms)
	}
	write(nil)
	check("under a removal no admin signed", 90*24*time.Hour, false)
	for range 30 {
		write(EncodeEvsLfsSettings(7))
	}
	alarms = 0
	check("under more versions than a prune reads", 0, true)
	if alarms != evsLfsAlarmMaxCount {
		t.Errorf("%d alarms for them", alarms)
	}
	// an admin's version that does not decode
	args.IsAdmin = evsTestLfsAdmin(true)
	write([]byte{0xff})
	check("over an admin's version that does not decode", 0, true)
	write(nil)
	result, err := EvsLfsPrune(ctx, args)
	if err != nil || result.Window != 30*24*time.Hour || prune.present(t, old) {
		t.Fatalf("after an admin removed the file: %+v, %v", result, err)
	}
}

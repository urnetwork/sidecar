// The legs' own values (owner decision 815): ApplyMobileEvsSettings, ApplyMobileSidecarSearchSettings,
// ApplyWorkerEvsSettings and ApplyWorkerSidecarSearchSettings against the design, and the defaults of the leg a test
// runs on: a phone's on the phone legs, with iOS's or Android's budget and mail profile, a browser Worker's §6.6
// values, pass cost, budget, searches and evs uploads on js/wasm, and the desktop daemon's on every other leg.
// settings_leg_build_test.go holds which legs are which.

package sidecar

import (
	"reflect"
	"runtime"
	"testing"
	"time"
)

// The desktop daemon's search settings as the leg running a test defaults them: a phone's on the phone legs, and a
// browser Worker's on js/wasm.
func testLegSearchSettings(settings SidecarSearchSettings) SidecarSearchSettings {
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegAndroid:
		ApplyMobileSidecarSearchSettings(&settings)
	case sidecarLegWorker:
		ApplyWorkerSidecarSearchSettings(&settings)
	}
	return settings
}

// §6.6's desktop values as the leg running a test defaults them: the mobile ones on the phone and js legs.
func testLegProtocolSettings(settings SidecarProtocolSettings) SidecarProtocolSettings {
	if sidecarPhoneLeg || sidecarSettingsLeg == sidecarLegWorker {
		ApplyMobileSidecarProtocolSettings(&settings)
	}
	if sidecarSettingsLeg == sidecarLegWorker {
		// a browser alone asks again where its socket is refused (§6.8)
		settings.UnhintedRefetchInterval = 15 * time.Second
		// a page's Worker has no peer connections
		settings.EnablePeerP2p = false
	}
	return settings
}

// The budget as the leg running a test defaults it: 32 MiB in the iOS app and on js/wasm, 16 MiB on Android, and 128
// MiB on every other leg.
func testLegMemoryBudgetByteCount() int64 {
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegWorker:
		return 32 * 1024 * 1024
	case sidecarLegAndroid:
		return 16 * 1024 * 1024
	default:
		return 128 * 1024 * 1024
	}
}

func TestMobileEvsSettingsMatchDesign(t *testing.T) {
	settings := DefaultEvsSettings()
	ApplyMobileEvsSettings(settings)

	// the defaults with the design's phone values written over them, so a value this leaves alone or one it should not
	// touch both fail
	want := DefaultEvsSettings()
	want.DiffMaxByteCount = 1024 * 1024
	want.UploadConcurrency = 2
	want.PartConcurrency = 2
	want.MapPartFillByteCount = 1024 * 1024
	want.MapUploadCount = 2
	want.ReadShareByteCount = 2 * 1024 * 1024
	want.ReadShareValueByteCount = 256 * 1024
	want.QueueByteCount = 4 * 1024 * 1024 * 1024
	want.SearchTextCacheByteCount = 4 * 1024 * 1024
	want.SearchTextMaxByteCount = 1024 * 1024
	want.MapperMobile = true
	want.SubscribeBackground = false
	want.SubscribeWakesOnly = true
	want.NamesCacheByteCount = 32 * 1024 * 1024
	want.NamesCacheWhere = "on this phone"
	want.NamesHeldCount = 20_000
	want.HolderStatementCount = 128
	if *settings != *want {
		t.Errorf("%+v, want %+v", *settings, *want)
	}
}

// What a phone holds of a path map stays within R-EVS-14's 4 MiB: its uploads stream each part from disk, so the most
// is the part it signs, held about twice as Sign takes it whole and copies it, beside its encoder, held to an
// operation's 1 MiB Blob budget (owner decision 815). And the delta encoder indexes every block of the largest base a
// phone diffs, so no phone diff is sampled (evs_git_delta.go).
func TestMobileEvsBoundsAreConsistent(t *testing.T) {
	settings := DefaultEvsSettings()
	ApplyMobileEvsSettings(settings)

	if signing := 2*settings.MapPartFillByteCount + 1024*1024; 4*1024*1024 < signing {
		t.Errorf("signing a map part holds about %d B", signing)
	}
	if indexed := int64(DefaultEvsGitDeltaSettings().IndexBlockCount) * evsGitDeltaBlockSize; indexed < settings.DiffMaxByteCount {
		t.Errorf("the delta index covers %d B of a %d B base", indexed, settings.DiffMaxByteCount)
	}
}

func TestWorkerEvsSettingsMatchDesign(t *testing.T) {
	settings := DefaultEvsSettings()
	ApplyWorkerEvsSettings(settings)

	// the defaults with one upload at a time, a names cache in bytes, fewer of a ref's statements read for an erasure's
	// holders, a Worker's shared reads and its queue's room written over them, so a value this leaves alone or one it should not touch
	// both fail
	want := DefaultEvsSettings()
	want.UploadConcurrency = 1
	want.PartConcurrency = 1
	want.MapUploadCount = 1
	want.ReadShareByteCount = 4 * 1024 * 1024
	want.QueueByteCount = 1024 * 1024 * 1024
	want.NamesCacheByteCount = 32 * 1024 * 1024
	want.NamesCacheWhere = "in this browser"
	want.NamesHeldCount = 20_000
	want.HolderStatementCount = 128
	if *settings != *want {
		t.Errorf("%+v, want %+v", *settings, *want)
	}
}

// Each of a Worker's upload pools holds at most a segment's 8 MiB at once, though Go's fetch transport reads every
// request's whole body, so the three together stay well within §18.4's 64 MiB heap.
func TestWorkerEvsUploadsHoldOneBodyEach(t *testing.T) {
	settings := DefaultEvsSettings()
	ApplyWorkerEvsSettings(settings)

	for name, heldByteCount := range map[string]int64{
		"segments":  int64(settings.UploadConcurrency) * EvsSegmentMaxByteCount,
		"parts":     int64(settings.PartConcurrency) * int64(DefaultEvsFormatSettings().PartMaxByteCount),
		"map parts": int64(settings.MapUploadCount) * int64(settings.MapPartFillByteCount),
	} {
		if 8*1024*1024 < heldByteCount {
			t.Errorf("%s in flight hold %d B", name, heldByteCount)
		}
	}
}

func TestMobileSearchSettingsMatchDesign(t *testing.T) {
	settings := DefaultSidecarSettings().Search
	ApplyMobileSidecarSearchSettings(settings)

	want := DefaultSidecarSettings().Search
	want.AllPolicy = "wifi_charging"
	want.AllCacheByteCount = 256 * 1024 * 1024
	want.UnusedAllAge = 30 * 24 * time.Hour
	want.MemoryByteCount = 4*1024*1024 + 256*1024
	want.DaemonSearchCount = 1
	want.SyncRoundCount = 1
	want.DirectoryBuckets = false
	want.RemoteServe = false
	want.RemoteAsk = true
	if !reflect.DeepEqual(settings, want) {
		t.Errorf("%+v, want %+v", *settings, *want)
	}
}

func TestWorkerSearchSettingsMatchDesign(t *testing.T) {
	settings := DefaultSidecarSettings().Search
	ApplyWorkerSidecarSearchSettings(settings)

	want := DefaultSidecarSettings().Search
	want.MemoryByteCount = 8*1024*1024 + 256*1024
	want.DaemonSearchCount = 1
	// DESIGN-DETAILS 7.2.1's one sync round a network on a page Worker
	want.SyncRoundCount = 1
	if !reflect.DeepEqual(settings, want) {
		t.Errorf("%+v, want %+v", *settings, *want)
	}
	// its one search of §18.4's 8 MiB fits MemoryByteCount beside the version-table pages, as NewSearchCache holds them
	if settings.MemoryByteCount < int64(settings.DaemonSearchCount)*8*1024*1024+settings.VersionCacheByteCount {
		t.Errorf("%d searches of 8 MiB and %d B of pages in %d B", settings.DaemonSearchCount, settings.VersionCacheByteCount,
			settings.MemoryByteCount)
	}
}

// A phone's values pass what NewSidecar refuses at either phone's budget, its one search fits MemoryByteCount beside
// the version-table pages, as NewSearchCache holds them, and §6's process caps and that search fit Android's 16 MiB
// together.
func TestMobileSettingsValidate(t *testing.T) {
	for _, memoryBudgetByteCount := range []int64{32 * 1024 * 1024, 16 * 1024 * 1024} {
		settings := validSidecarSettings()
		ApplyMobileEvsSettings(settings.Evs)
		ApplyMobileSidecarSearchSettings(settings.Search)
		ApplyMobileSidecarProtocolSettings(settings.ProtocolSettings)
		settings.KeychainSettings.PassMemoryByteCount = 19 * 1024 * 1024
		settings.KeychainSettings.PassIterationCount = 2
		settings.KeychainSettings.PassThreadCount = 1
		settings.MemoryBudgetByteCount = memoryBudgetByteCount
		if err := settings.validate(); err != nil {
			t.Error(err)
		}
		search := settings.Search
		if search.MemoryByteCount < int64(search.DaemonSearchCount)*4*1024*1024+search.VersionCacheByteCount {
			t.Errorf("%d searches of 4 MiB and %d B of pages in %d B", search.DaemonSearchCount, search.VersionCacheByteCount, search.MemoryByteCount)
		}
		protocol := settings.ProtocolSettings
		heldByteCount := protocol.ReassemblyProcessByteCount + protocol.IdempotencyProcessByteCount +
			protocol.StreamProcessCreditByteCount + search.MemoryByteCount
		if memoryBudgetByteCount < heldByteCount {
			t.Errorf("the caps and a search take %d B of %d B", heldByteCount, memoryBudgetByteCount)
		}
	}
}

// Every constructor gives its leg's values, each row's in sidecarLegClass's order: the desktop daemon's, the iOS app's,
// Android's and a browser Worker's.
func TestDefaultsAreTheLegs(t *testing.T) {
	// GOOS ios is also gomobile's macOS binding step, which runs no test, so it alone names no class here
	systemLegs := map[string]sidecarLegClass{
		"darwin": sidecarLegDesktop, "linux": sidecarLegDesktop, "windows": sidecarLegDesktop,
		"android": sidecarLegAndroid, "js": sidecarLegWorker,
	}
	if want, ok := systemLegs[runtime.GOOS]; ok && sidecarSettingsLeg != want {
		t.Errorf("a %s build is leg %d, not %d", runtime.GOOS, sidecarSettingsLeg, want)
	}

	settings := DefaultSidecarSettings()
	if *settings.Evs != *DefaultEvsSettings() {
		t.Errorf("Evs %+v, not DefaultEvsSettings's", *settings.Evs)
	}
	evs, search, protocol, keychain := settings.Evs, settings.Search, settings.ProtocolSettings, settings.KeychainSettings

	var noSocketNames *SidecarSocketNamesSettings
	desktopEvs := []any{int64(8 * 1024 * 1024), 4, 4, 7 * 1024 * 1024, 4, false, true}
	phoneEvs := []any{int64(1024 * 1024), 2, 2, 1024 * 1024, 2, true, false}
	workerEvs := []any{int64(8 * 1024 * 1024), 1, 1, 7 * 1024 * 1024, 1, false, true}
	desktopSearch := []any{"background", int64(0), time.Duration(0), int64(64 * 1024 * 1024), 4, 4, true, true, false}
	phoneSearch := []any{"wifi_charging", int64(256 * 1024 * 1024), 30 * 24 * time.Hour, int64(4*1024*1024 + 256*1024), 1, 1,
		false, false, true}
	workerSearch := []any{"background", int64(0), time.Duration(0), int64(8*1024*1024 + 256*1024), 1, 1, true, true, false}
	desktopProtocol := []any{8, int64(2 * 1024 * 1024), int64(16 * 1024 * 1024), int64(256 * 1024), int64(4 * 1024 * 1024),
		int64(256 * 1024), int64(1024 * 1024), int64(8 * 1024 * 1024), int64(64 * 1024 * 1024)}
	phoneProtocol := []any{4, int64(512 * 1024), int64(2 * 1024 * 1024), int64(64 * 1024), int64(512 * 1024), int64(64 * 1024),
		int64(256 * 1024), int64(1024 * 1024), int64(8 * 1024 * 1024)}
	desktopPass := []any{int64(64 * 1024 * 1024), 3, 4}
	phonePass := []any{int64(19 * 1024 * 1024), 2, 1}

	checks := []struct {
		name string
		got  any
		want [4]any
	}{
		// §11.11's mobile row and DESIGN-DETAILS 9.2.2 on a phone, and one upload at a time on a Worker
		{
			name: "evs",
			got: []any{evs.DiffMaxByteCount, evs.UploadConcurrency, evs.PartConcurrency, evs.MapPartFillByteCount, evs.MapUploadCount,
				evs.MapperMobile, evs.SubscribeBackground},
			want: [4]any{desktopEvs, phoneEvs, phoneEvs, workerEvs},
		},
		// §18.4's modes, caps, targets, directory and remote rows on a phone; on a Worker the targets row's one search in
		// 8 MiB beside the version-table pages and DESIGN-DETAILS 7.2.1's one sync round, its main setting the rest
		{
			name: "search",
			got: []any{search.AllPolicy, search.AllCacheByteCount, search.UnusedAllAge, search.MemoryByteCount, search.DaemonSearchCount,
				search.SyncRoundCount, search.DirectoryBuckets, search.RemoteServe, search.RemoteAsk},
			want: [4]any{desktopSearch, phoneSearch, phoneSearch, workerSearch},
		},
		// §6.6's values after each semicolon on a phone and a Worker, 2 MiB of reassembly and 8 MiB of stream credit a
		// process among them
		{
			name: "protocol",
			got: []any{protocol.ReassemblyPeerCount, protocol.ReassemblyPeerByteCount, protocol.ReassemblyProcessByteCount,
				protocol.IdempotencyPeerByteCount, protocol.IdempotencyProcessByteCount, protocol.StreamMinWindowByteCount,
				protocol.StreamMaxWindowByteCount, protocol.StreamPeerCreditByteCount, protocol.StreamProcessCreditByteCount},
			want: [4]any{desktopProtocol, phoneProtocol, phoneProtocol, phoneProtocol},
		},
		// §5.9's pass: RFC 9106 §4's, and OWASP's on a phone and a Worker, for new wraps only
		// (TestAWrapKeepsItsCostUnderOwaspsCost)
		{
			name: "pass",
			got:  []any{keychain.PassMemoryByteCount, keychain.PassIterationCount, keychain.PassThreadCount},
			want: [4]any{desktopPass, phonePass, phonePass, phonePass},
		},
		// §18.4's budget row, and a Worker's 32 MiB inside its 64 MiB heap
		{
			name: "MemoryBudgetByteCount",
			got:  settings.MemoryBudgetByteCount,
			want: [4]any{int64(128 * 1024 * 1024), int64(32 * 1024 * 1024), int64(16 * 1024 * 1024), int64(32 * 1024 * 1024)},
		},
		// §18.4's app hosts and ur.io's page, which receive only while open and never index mail (owner decisions 197, 1150)
		{
			name: "mail profile",
			got:  DefaultMailSettings().Profile,
			want: [4]any{MailHostProfileDaemon, MailHostProfileIos, MailHostProfileAndroid, MailHostProfilePage},
		},
		// a page has the sockets for its mail and its network's store alone (owner decisions 1150, 1440)
		{
			name: "socket names",
			got:  settings.Sockets.Names,
			want: [4]any{noSocketNames, noSocketNames, noSocketNames, &SidecarSocketNamesSettings{
				Listen: []string{"smtp/25/mx"}, Dial: []string{"ur/smtpedge", "evs/store"},
			}},
		},
	}
	for _, check := range checks {
		if want := check.want[sidecarSettingsLeg]; !reflect.DeepEqual(check.got, want) {
			t.Errorf("%s %v, want %v", check.name, check.got, want)
		}
	}
}

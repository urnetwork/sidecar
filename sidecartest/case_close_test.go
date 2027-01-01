// The shared close's own tests: each of the ten checks passes on what it should and fails on the one thing it is
// there to find, judged through a recorder in place of a testing.TB.

package sidecartest

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/pushservice"
)

// A testing.TB's part of a close, kept.
type caseRecorder struct {
	stateLock sync.Mutex
	cleanups  []func()
	errors    []string
	logs      []string
	failed    bool
	skipped   bool
}

func (self *caseRecorder) Helper() {}

func (self *caseRecorder) Cleanup(cleanup func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.cleanups = append(self.cleanups, cleanup)
}

func (self *caseRecorder) Failed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failed
}

func (self *caseRecorder) Skipped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.skipped
}

func (self *caseRecorder) Logf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.logs = append(self.logs, fmt.Sprintf(format, args...))
}

func (self *caseRecorder) Errorf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.errors = append(self.errors, fmt.Sprintf(format, args...))
	self.failed = true
}

// Ends the test the recorder stands for: its cleanups, newest first.
func (self *caseRecorder) end() {
	for {
		cleanup := func() func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.cleanups) == 0 {
				return nil
			}
			last := self.cleanups[len(self.cleanups)-1]
			self.cleanups = self.cleanups[:len(self.cleanups)-1]
			return last
		}()
		if cleanup == nil {
			return
		}
		cleanup()
	}
}

func (self *caseRecorder) text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return strings.Join(self.errors, "\n")
}

// Reads nothing of this process, which only the leftovers tests are of.
func caseTestSettings() *CaseCloseSettings {
	settings := DefaultCaseCloseSettings()
	settings.Leftovers = nil
	return settings
}

// Reads this process and a root of the test's own, with bounds for a thing that never goes.
func caseTestLeftoversSettings(t *testing.T) *CaseCloseSettings {
	settings := DefaultCaseCloseSettings()
	settings.SettleTimeout = 100 * time.Millisecond
	settings.SettleInterval = 5 * time.Millisecond
	settings.Leftovers.RootDirectories = []string{t.TempDir()}
	return settings
}

// A close with every check left out but on, whose sources arrange gives. It runs the case to its end and returns the
// recorder.
func caseCloseOf(t *testing.T, settings *CaseCloseSettings, on CaseCheck, arrange func(caseClose *CaseClose)) *caseRecorder {
	t.Helper()
	recorder := &caseRecorder{}
	caseClose := NewCaseClose(recorder, "CASE-1", settings)
	for _, check := range CaseChecks() {
		if check != on {
			caseClose.LeaveOut(check, "this test is of "+string(on))
		}
	}
	arrange(caseClose)
	caseClose.CheckWorld(t.Context())
	recorder.end()
	return recorder
}

func requireCaseErrors(t *testing.T, name string, recorder *caseRecorder, wants ...string) {
	t.Helper()
	text := recorder.text()
	if len(wants) == 0 && text != "" {
		t.Errorf("%s: the close found %s", name, text)
	}
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s: the close did not find %q in %q", name, want, text)
		}
	}
}

func TestCaseCloseNeedsEveryCheckDeclared(t *testing.T) {
	recorder := &caseRecorder{}
	caseClose := NewCaseClose(recorder, "CASE-1", caseTestSettings())
	caseClose.TurnOn(CaseCheckBounds)
	caseClose.LeaveOut(CaseCheckMoney, "the case moves no balance")
	recorder.end()
	text := recorder.text()
	for _, check := range CaseChecks() {
		undeclared := fmt.Sprintf("CASE-1: %s: neither turned on nor left out", check)
		if declared := check == CaseCheckBounds || check == CaseCheckMoney; strings.Contains(text, undeclared) == declared {
			t.Errorf("%s: declared %t, and the close says %q", check, declared, text)
		}
	}
	if !strings.Contains(text, "ended without CheckWorld") {
		t.Errorf("a case whose world was never checked passed: %q", text)
	}
	receipt := recorder.logs[len(recorder.logs)-1]
	if !strings.HasPrefix(receipt, CaseReceiptMarker+" {") || !strings.Contains(receipt, `"money":{"state":"left_out","reason":"the case moves no balance"}`) ||
		!strings.Contains(receipt, `"passed":false`) {
		t.Errorf("the receipt reads %q", receipt)
	}
}

func TestCaseCloseRefusesWhatItWasNotScriptedFor(t *testing.T) {
	read := func(ctx context.Context) (*CaseReading, error) { return NewCaseReading(), nil }
	for _, check := range []struct {
		name string
		call func(caseClose *CaseClose)
	}{
		{"an unknown check", func(caseClose *CaseClose) { caseClose.LeaveOut("weather", "why") }},
		{"no reason", func(caseClose *CaseClose) { caseClose.LeaveOut(CaseCheckMoney, " ") }},
		{"left out twice", func(caseClose *CaseClose) {
			caseClose.LeaveOut(CaseCheckMoney, "why")
			caseClose.LeaveOut(CaseCheckMoney, "why")
		}},
		{"read and left out", func(caseClose *CaseClose) {
			caseClose.Probe(CaseCheckMoney, "ledger", read)
			caseClose.LeaveOut(CaseCheckMoney, "why")
		}},
		{"left out and read", func(caseClose *CaseClose) {
			caseClose.LeaveOut(CaseCheckMoney, "why")
			caseClose.Probe(CaseCheckMoney, "ledger", read)
		}},
		{"two sources of one name", func(caseClose *CaseClose) {
			caseClose.Probe(CaseCheckMoney, "ledger", read)
			caseClose.Probe(CaseCheckMoney, "ledger", read)
		}},
		{"leftovers the settings do not read", func(caseClose *CaseClose) { caseClose.TurnOn(CaseCheckLeftovers) }},
		{"a check with no source of its own", func(caseClose *CaseClose) { caseClose.TurnOn(CaseCheckPrivacy) }},
		{"a source after the world was read", func(caseClose *CaseClose) {
			caseClose.CheckWorld(t.Context())
			caseClose.Probe(CaseCheckMoney, "ledger", read)
		}},
		{"the world read twice", func(caseClose *CaseClose) {
			caseClose.CheckWorld(t.Context())
			caseClose.CheckWorld(t.Context())
		}},
	} {
		recorder := &caseRecorder{}
		caseClose := NewCaseClose(recorder, "CASE-1", caseTestSettings())
		check.call(caseClose)
		requireCaseErrors(t, check.name, recorder, ErrCaseUnscripted.Error())
		calls := caseClose.Log().Calls()
		if !slices.ContainsFunc(calls, func(call *CaseCall) bool { return strings.Contains(call.Err, ErrCaseUnscripted.Error()) }) {
			t.Errorf("%s: the log does not hold the refused call", check.name)
		}
		recorder.end()
	}
	if err := error(&CaseUnscriptedError{Piece: "close", Call: "read", Why: "why"}); !errors.Is(err, ErrCaseUnscripted) {
		t.Errorf("%v is not ErrCaseUnscripted", err)
	}
}

func TestCaseCloseFailsASourceThatReadNothing(t *testing.T) {
	for _, check := range []struct {
		name string
		read CaseRead
		want string
	}{
		{"no count", func(ctx context.Context) (*CaseReading, error) { return NewCaseReading(), nil }, "looked at nothing"},
		{"a zero count", func(ctx context.Context) (*CaseReading, error) {
			reading := NewCaseReading()
			reading.Looked("lines", 0)
			return reading, nil
		}, "looked at no lines"},
		{"an error", func(ctx context.Context) (*CaseReading, error) { return nil, errors.New("the store is down") }, "the store is down"},
		{"no answer", func(ctx context.Context) (*CaseReading, error) { return nil, nil }, "answered nothing"},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			caseClose.Probe(CaseCheckMoney, "ledger", check.read)
		})
		requireCaseErrors(t, check.name, recorder, check.want)
	}
}

// A case whose own time ended before its close is looked at like any other: every source of its world is read, each with
// a time of its own.
func TestCaseCloseReadsTheWorldOfACaseWhoseTimeEnded(t *testing.T) {
	recorder := &caseRecorder{}
	caseClose := NewCaseClose(recorder, "CASE-1", caseTestSettings())
	for _, check := range CaseChecks() {
		if check != CaseCheckMoney {
			caseClose.LeaveOut(check, "this test is of money")
		}
	}
	readCount := 0
	for _, name := range []string{"ledger", "other ledger"} {
		caseClose.Probe(CaseCheckMoney, name, func(ctx context.Context) (*CaseReading, error) {
			readCount++
			if _, bounded := ctx.Deadline(); !bounded {
				return nil, errors.New("the source has no time of its own")
			}
			reading := NewCaseReading()
			reading.Looked("lines", 1)
			return reading, ctx.Err()
		})
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	caseClose.CheckWorld(ended)
	recorder.end()
	requireCaseErrors(t, "a case past its time", recorder)
	if readCount != 2 {
		t.Errorf("%d of 2 sources were read", readCount)
	}
}

func TestCaseCloseJudgesNoSkippedCaseItNeverReadAndOnlyLogsAFailedOnes(t *testing.T) {
	skipped := &caseRecorder{}
	NewCaseClose(skipped, "CASE-1", caseTestSettings())
	skipped.skipped = true
	skipped.end()
	if len(skipped.errors) != 0 || len(skipped.logs) != 0 {
		t.Errorf("a skipped case's close said %q and %q", skipped.errors, skipped.logs)
	}
	// one that took its steps and closed, and skips to name a part it has not
	ended := caseCloseOf(t, caseTestSettings(), CaseCheckOnce, func(caseClose *CaseClose) {
		caseClose.Effects().Did("file version", "notes.txt")
		caseClose.Effects().Read("file version", func(ctx context.Context) ([]string, error) { return nil, nil })
		caseClose.TurnOn(CaseCheckOnce)
		caseClose.reporter.(*caseRecorder).skipped = true
	})
	requireCaseErrors(t, "a case that skips once it has closed", ended, "file version notes.txt landed 0 times, want 1")
	failed := &caseRecorder{}
	caseClose := NewCaseClose(failed, "CASE-1", caseTestSettings())
	caseClose.ProbeAfter(CaseCheckLeftovers, "one", func(ctx context.Context) (*CaseReading, error) {
		return nil, errors.New("something is left")
	})
	failed.failed = true
	failed.end()
	if logs := strings.Join(failed.logs, "\n"); len(failed.errors) != 0 || !strings.Contains(logs, "something is left") {
		t.Errorf("a failed case's close said %q and %q", failed.errors, logs)
	}
}

func TestCaseClosePrivacyFindsACanaryAndOneNoDeviceShowed(t *testing.T) {
	classes := &CasePrivacySettings{Classes: []PrivacyClass{PrivacyClassLog}}
	for _, check := range []struct {
		name     string
		settings *CasePrivacySettings
		run      func(caseClose *CaseClose, capture *PrivacyCapture)
		wants    []string
	}{
		{"clean", classes, func(caseClose *CaseClose, capture *PrivacyCapture) {
			caseClose.Screens().Showed("phone", "file", capture.CanaryText("file name"))
			caseClose.Screens().Showed("phone", "body", string(capture.Canary("body")))
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
		}, nil},
		{"in a log", classes, func(caseClose *CaseClose, capture *PrivacyCapture) {
			canary := capture.CanaryText("file name")
			caseClose.Screens().Showed("phone", "file", canary)
			capture.Add(PrivacyClassLog, "api", []byte("opened "+canary))
		}, []string{"file name in CC4/log"}},
		{"never used", classes, func(caseClose *CaseClose, capture *PrivacyCapture) {
			capture.CanaryText("file name")
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
		}, []string{"no device showed the canary file name"}},
		{"never used, with its reason", &CasePrivacySettings{
			Classes: classes.Classes, UnshownKindReasons: map[string]string{"cloud key": "the cloud's console shows no key again"},
		}, func(caseClose *CaseClose, capture *PrivacyCapture) {
			capture.CanaryText("cloud key")
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
		}, nil},
		{"no canary", classes, func(caseClose *CaseClose, capture *PrivacyCapture) {
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
		}, []string{"no canaries planted"}},
		{"no canary, with its reason", &CasePrivacySettings{Classes: classes.Classes, NoCanaryReason: "nobody writes anything"}, func(caseClose *CaseClose, capture *PrivacyCapture) {
			capture.AddSecret("content key", []byte("a synthetic key of 32 bytes....."))
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
		}, nil},
		{"a key where nobody writes anything", &CasePrivacySettings{Classes: classes.Classes, NoCanaryReason: "nobody writes anything"}, func(caseClose *CaseClose, capture *PrivacyCapture) {
			capture.AddSecret("content key", []byte("a synthetic key of 32 bytes....."))
			capture.Add(PrivacyClassLog, "api", []byte("opened with a synthetic key of 32 bytes....."))
		}, []string{"content key in CC4/log"}},
		{"a canary where nobody writes anything", &CasePrivacySettings{Classes: classes.Classes, NoCanaryReason: "nobody writes anything"}, func(caseClose *CaseClose, capture *PrivacyCapture) {
			caseClose.Screens().Showed("phone", "file", capture.CanaryText("file name"))
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
		}, []string{"says that it plants no canary, and planted 1 kinds"}},
		{"a class that held nothing", classes, func(caseClose *CaseClose, capture *PrivacyCapture) {
			caseClose.Screens().Showed("phone", "file", capture.CanaryText("file name"))
		}, []string{"looked at no CC4/log"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			check.run(caseClose, capture)
			caseClose.ScanPrivacy("world", capture, check.settings)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// A text the case chose is looked for, and asked of a device, as a made canary is.
func TestCaseClosePrivacyFindsAPlantInTheCasesOwnWords(t *testing.T) {
	const note = "Dana's private first-run note."
	for _, check := range []struct {
		name   string
		stored string
		showed string
		wants  []string
	}{
		{"sealed and shown", "sealed", note, nil},
		{"stored open", "body=" + note, note, []string{"value note in CC1/handler evs"}},
		{"never shown", "sealed", "another note", []string{"no device showed the canary note"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			caseClose.Plant(capture, "note", note)
			capture.Add(PrivacyClassHandler, "evs", []byte(check.stored))
			caseClose.Screens().Showed("phone", "note", check.showed)
			settings := DefaultCasePrivacySettings()
			settings.Classes = []PrivacyClass{PrivacyClassHandler}
			caseClose.ScanPrivacy("world", capture, settings)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// What a server is asked and an exchange carries as the world closes is looked through like what came before, and each
// thing found is found once.
func TestCaseClosePrivacyScansTheTrafficAWorldClosesWith(t *testing.T) {
	for _, check := range []struct {
		name   string
		before func(capture *PrivacyCapture, canary string)
		after  func(capture *PrivacyCapture, canary string)
		wants  []string
	}{
		{name: "a clean close", after: func(capture *PrivacyCapture, canary string) {
			capture.Add(PrivacyClassHandler, "evs", []byte("goodbye"))
		}},
		{name: "a canary in a last request", after: func(capture *PrivacyCapture, canary string) {
			capture.Add(PrivacyClassHandler, "evs", []byte("goodbye "+canary))
		}, wants: []string{"world as it closed: canary text file name in CC1/handler evs"}},
		{name: "a last frame that is not sealed", after: func(capture *PrivacyCapture, canary string) {
			capture.AddFrame(connect.NewId(), connect.NewId(), []byte("no frame at all"))
		}, wants: []string{"world as it closed: "}},
		{name: "a canary before the scan", before: func(capture *PrivacyCapture, canary string) {
			capture.Add(PrivacyClassHandler, "evs", []byte("hello "+canary))
		}, wants: []string{"world: canary text file name in CC1/handler evs"}},
		{name: "a frame before the scan that is not sealed", before: func(capture *PrivacyCapture, canary string) {
			capture.AddFrame(connect.NewId(), connect.NewId(), []byte("no frame at all"))
		}, wants: []string{"world: "}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			canary := capture.CanaryText("file name")
			caseClose.Screens().Showed("phone", "file", canary)
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
			if check.before != nil {
				check.before(capture, canary)
			}
			caseClose.ScanPrivacy("world", capture, &CasePrivacySettings{Classes: []PrivacyClass{PrivacyClassLog}})
			caseClose.reporter.Cleanup(func() {
				if check.after != nil {
					check.after(capture, canary)
				}
			})
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
		wantCount := 0
		if 0 < len(check.wants) {
			wantCount = 1
		}
		if count := strings.Count(recorder.text(), string(PrivacyClassHandler)) + strings.Count(recorder.text(), string(PrivacyClassFrame)); count != wantCount {
			t.Errorf("%s: found %d times: %s", check.name, count, recorder.text())
		}
	}
}

// A scan whose hook gave it no key has looked for none.
func TestCaseClosePrivacyNeedsTheKeysItsHookSaw(t *testing.T) {
	for _, check := range []struct {
		name   string
		hooked bool
		keys   int
		wants  []string
	}{
		{"no hook", false, 0, nil},
		{"a hook that saw a key", true, 1, nil},
		{"a hook that saw none", true, 0, []string{"looked at no keys the test hook saw"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			caseClose.Screens().Showed("phone", "file", capture.CanaryText("file name"))
			capture.Add(PrivacyClassLog, "api", []byte("a request"))
			for range check.keys {
				capture.AddSecret("content key", []byte("a synthetic key of 32 bytes....."))
			}
			caseClose.ScanPrivacy("world", capture, &CasePrivacySettings{Classes: []PrivacyClass{PrivacyClassLog}, KeysHooked: check.hooked})
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// What a push service is sent is looked through, and holds a topic class and a version alone.
func TestCaseClosePrivacyReadsThePushes(t *testing.T) {
	for _, check := range []struct {
		name  string
		class string
		token string
		wants []string
	}{
		{name: "a wake", class: "mail", token: "a synthetic token"},
		{name: "a subject in a wake", class: "canary", token: "a synthetic token", wants: []string{"its topic class", "subject in CC4/wake wake apns 0 body"}},
		{name: "a token that names the person", class: "mail", token: "canary", wants: []string{"subject in CC4/wake wake apns 0 token"}},
		{name: "a device nothing woke"},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			canary := capture.CanaryText("subject")
			vendor := NewFakeWakeVendor(pushservice.WakePlatformApns, nil)
			caseClose.ScanPushes("pushes", capture, []*FakeWakeVendor{vendor})
			if check.class != "" {
				class, token := strings.ReplaceAll(check.class, "canary", canary), strings.ReplaceAll(check.token, "canary", canary)
				vendor.Send(t.Context(), token, &pushservice.WakePayload{TopicClass: class, Version: 7})
			}
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
	recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
		caseClose.ScanPushes("pushes", NewPrivacyCapture(), nil)
	})
	requireCaseErrors(t, "no vendor at all", recorder, "looked at no vendors")
}

func TestCaseClosePrivacyNeedsALogToHoldSomething(t *testing.T) {
	recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
		caseClose.ScanPrivacyAfter("logs", NewPrivacyCapture(), func(ctx context.Context) ([]*PrivacyItem, error) {
			return []*PrivacyItem{{Class: PrivacyClassLog, Name: "evs"}}, nil
		})
	})
	requireCaseErrors(t, "an empty log", recorder, "looked at no items that hold something")
}

func TestCaseClosePrivacyScansWhatWasWrittenAsTheWorldClosed(t *testing.T) {
	for _, leaks := range []bool{false, true} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			canary := capture.CanaryText("file name")
			line := "closed"
			if leaks {
				line += " " + canary
			}
			caseClose.ScanPrivacyAfter("logs", capture, func(ctx context.Context) ([]*PrivacyItem, error) {
				return []*PrivacyItem{{Class: PrivacyClassLog, Name: "evs", Body: []byte(line)}}, nil
			})
		})
		if leaks {
			requireCaseErrors(t, "a leak at the close", recorder, "file name in CC4/log evs")
		} else {
			requireCaseErrors(t, "a clean close", recorder)
		}
	}
}

// A device's own store holds sealed objects alone, and only it is looked through: the rest of a device's folder is the
// person's.
func TestCaseClosePrivacyReadsAStoreADeviceHeld(t *testing.T) {
	networkId := sidecar.NewId()
	sealed, leak := "ur/store/"+networkId.String()+"/log/1", "file name in CC5/store the nas's store leak"
	// the check's other source, which finds nothing
	world := func(ctx context.Context) (*CaseReading, error) {
		reading := NewCaseReading()
		reading.Looked("items", 1)
		return reading, nil
	}
	for _, check := range []struct {
		name      string
		community bool
		paths     []string
		wants     []string
		// the device stops, and its folder goes, before the case turns the check on
		stopsEarly bool
	}{
		{name: "sealed objects alone", community: true, paths: []string{sealed}},
		{name: "a word of the person's in the store", community: true, paths: []string{sealed, "ur/store/" + networkId.String() + "/leak"}, wants: []string{leak}},
		{name: "a second store", community: true, paths: []string{"ur/store/" + sidecar.StorageStoreDirectoryName(networkId, make([]byte, 32)) + "/leak"}, wants: []string{leak}},
		{name: "the person's own files", community: true, paths: []string{sealed, "ur/files/leak", "store/leak"}},
		{name: "a Community network whose store nobody read", community: true, paths: []string{"ur/files/leak"}, wants: []string{"looked at no CC5/store"}},
		{name: "a hosted network", paths: []string{"ur/files/leak"}},
		{name: "a store on a device though the case named none", paths: []string{"ur/store/" + networkId.String() + "/leak"}, wants: []string{leak}},
		{name: "a device that was gone before the last step", community: true, paths: []string{"ur/store/" + networkId.String() + "/leak"}, wants: []string{leak}, stopsEarly: true},
		{name: "a device gone before it that the case did not name", paths: []string{"ur/store/" + networkId.String() + "/leak"}, wants: []string{leak}, stopsEarly: true},
	} {
		folder := t.TempDir()
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			canary := capture.CanaryText("file name")
			for _, path := range check.paths {
				body := "sealed"
				if filepath.Base(path) == "leak" {
					body = hex.EncodeToString([]byte(canary))
				}
				path = filepath.Join(folder, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			noneReason := "every network of the case keeps the hosted store"
			if check.community {
				noneReason = ""
			}
			caseClose.Probe(CaseCheckPrivacy, "world", world)
			held := caseClose.HeldStores(capture)
			if check.stopsEarly {
				held.Read("the nas", folder)
				if err := os.RemoveAll(folder); err != nil {
					t.Fatal(err)
				}
			}
			caseClose.ScanHeldStores("held stores", held, noneReason)
			if !check.stopsEarly {
				held.Read("the nas", folder)
			}
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
	unexplained := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
		caseClose.Probe(CaseCheckPrivacy, "world", world)
		caseClose.LeaveSourceOut(CaseCheckPrivacy, "held stores", " ")
	})
	requireCaseErrors(t, "a source left out without a reason", unexplained, "a source is left out by its name and with a reason")
	gone := caseCloseOf(t, caseTestSettings(), CaseCheckPrivacy, func(caseClose *CaseClose) {
		held := caseClose.HeldStores(NewPrivacyCapture())
		caseClose.ScanHeldStores("held stores", held, "every network of the case keeps the hosted store")
		held.Read("the nas", filepath.Join(t.TempDir(), "gone"))
	})
	requireCaseErrors(t, "a folder that is gone", gone, "the folder could not be walked")
}

func TestPrivacyCredentialPassesInItsOwnServersTrafficAlone(t *testing.T) {
	const bearer = "a synthetic bearer of 32 bytes..."
	for _, check := range []struct {
		kind   string
		class  PrivacyClass
		source string
		want   int
	}{
		{"a bearer sent to evs", PrivacyClassHandler, "evs request head", 0},
		{"a bearer sent to evs", PrivacyClassHandler, "gkm request head", 1},
		{"a bearer sent to evs", PrivacyClassLog, "evs request head", 1},
		{"a repo key", PrivacyClassHandler, "evs request head", 1},
	} {
		capture := NewPrivacyCapture()
		if err := capture.ExpectCredential("a bearer sent to", PrivacyClassHandler, "evs "); err != nil {
			t.Fatal(err)
		}
		capture.AddSecret(check.kind, []byte(bearer))
		capture.Add(check.class, check.source, []byte("Authorization: Bearer "+bearer))
		if findings := capture.Scan(); len(findings) != check.want {
			t.Errorf("%s in %s %s: %d findings, want %d", check.kind, check.class, check.source, len(findings), check.want)
		}
	}
	if err := NewPrivacyCapture().ExpectCredential("", PrivacyClassHandler, "evs"); err == nil {
		t.Error("a rule for every secret was taken")
	}
}

func TestPrivacyCredentialPassesOnTheRoutesThatTakeItAlone(t *testing.T) {
	const token = "a synthetic token of 32 bytes...."
	for request, want := range map[string]int{
		"POST /tls/cert-order\n":               0,
		"GET /tls/cert-order/one?wait=1\n":     0,
		"POST /tls/cert-orders\n":              1,
		"GET /network/devices?of=/tls/certs\n": 1,
	} {
		capture := NewPrivacyCapture()
		if err := capture.ExpectCredentialAt("service_token", PrivacyClassHandler, "api request head", regexp.MustCompile(`^(GET|POST) /tls/cert-order[/?\n]`)); err != nil {
			t.Fatal(err)
		}
		capture.AddSecret("service_token", []byte(token))
		capture.Add(PrivacyClassHandler, "api request head", []byte(request+"Authorization: Bearer "+token))
		if findings := capture.Scan(); len(findings) != want {
			t.Errorf("%q: %d findings, want %d", request, len(findings), want)
		}
	}
}

func TestCaseCloseMetadataFindsAFamilyWithNoRow(t *testing.T) {
	const id = "01a29b4c-e726-ac15-3eca-d3e8115fed93"
	enrollKeys := regexp.MustCompile(`network_enroll\..*`)
	inWords := func(row string, says string) *CaseRedisFamily {
		return &CaseRedisFamily{Pattern: enrollKeys, Row: row, Says: says}
	}
	for _, check := range []struct {
		name     string
		families []*CaseRedisFamily
		keys     []string
		wants    []string
	}{
		{"no store", nil, nil, []string{"no store to read"}},
		{"a family with no row", nil, []string{"{weather_report}today"}, []string{"is in no row of metadata_list.yml"}},
		{"two ids of a family with no tag", nil, []string{"weather_" + id, "weather_01a29b4c-e713-e67f-19c8-2ee696fe7e9e"},
			[]string{"redis family weather_<id> is in no row"}},
		{"a family its row covers in words", []*CaseRedisFamily{inWords("api-11", "Redis enrollment attempt histories")},
			[]string{"network_enroll.{enroll_key_" + id + "}.global"}, nil},
		{"a key past the family's pattern", []*CaseRedisFamily{{Pattern: regexp.MustCompile(`network_enroll`), Earlier: "server"}},
			[]string{"network_enroll.{a}"}, []string{"is in no row of metadata_list.yml"}},
		{"words the row does not say", []*CaseRedisFamily{inWords("api-11", "the weather")}, []string{"network_enroll.{a}"},
			[]string{"row api-11 no longer says that"}},
		{"a row that is gone", []*CaseRedisFamily{inWords("api-999", "the weather")}, []string{"network_enroll.{a}"},
			[]string{"metadata_list.yml does not hold"}},
		{"a family that says nothing for itself", []*CaseRedisFamily{{Pattern: enrollKeys}}, []string{"network_enroll.{a}"},
			[]string{"needs a key pattern and one of"}},
		{"a family whose row is still asked for", []*CaseRedisFamily{{Pattern: enrollKeys, Open: "which row holds it"}}, []string{"network_enroll.{a}"}, nil},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMetadata, func(caseClose *CaseClose) {
			caseClose.GuardStores("world", check.families, func(ctx context.Context) (*SchemaGuardStores, []*SchemaGuardCommunityNetwork, error) {
				return &SchemaGuardStores{RedisKeys: check.keys}, nil, nil
			})
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseClosePrivacyNeedsAnObjectUnlessTheCaseKeepsNone(t *testing.T) {
	for _, check := range []struct {
		name   string
		reason string
		wants  []string
	}{
		{"an empty store", "", []string{"looked at no CC3/object"}},
		{"a network that keeps its own", "its files are on a device of its own", nil},
	} {
		settings := caseTestSettings()
		settings.NoObjectsReason = check.reason
		recorder := caseCloseOf(t, settings, CaseCheckPrivacy, func(caseClose *CaseClose) {
			capture := NewPrivacyCapture()
			caseClose.Screens().Showed("phone", "file", capture.CanaryText("file name"))
			caseClose.ScanPrivacy("world", capture, &CasePrivacySettings{Classes: []PrivacyClass{PrivacyClassObject}})
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseMetadataNeedsAnObjectUnlessTheCaseKeepsNone(t *testing.T) {
	for _, check := range []struct {
		name   string
		reason string
		wants  []string
	}{
		{"an empty store", "", []string{"looked at no objects"}},
		{"a case that keeps nothing", "it ends before a file is written", nil},
	} {
		settings := caseTestSettings()
		settings.NoObjectsReason = check.reason
		blobs, _ := newTestGuardStores(t)
		recorder := caseCloseOf(t, settings, CaseCheckMetadata, func(caseClose *CaseClose) {
			families := []*CaseRedisFamily{{Pattern: regexp.MustCompile(`weather`), Earlier: "server"}}
			caseClose.GuardStores("world", families, func(ctx context.Context) (*SchemaGuardStores, []*SchemaGuardCommunityNetwork, error) {
				return &SchemaGuardStores{Blobs: blobs, RedisKeys: []string{"weather"}}, nil, nil
			})
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// A store that counts how often each of its clusters is listed.
type caseListedBlobs struct {
	sidecar.BlobStore
	listCounts map[string]int
}

func (self *caseListedBlobs) Cluster(clusterId string) (sidecar.BlobCluster, error) {
	return self.listed(self.BlobStore.Cluster(clusterId))
}

func (self *caseListedBlobs) SegmentCluster() (sidecar.BlobCluster, error) {
	return self.listed(self.BlobStore.SegmentCluster())
}

func (self *caseListedBlobs) listed(cluster sidecar.BlobCluster, err error) (sidecar.BlobCluster, error) {
	if err != nil {
		return nil, err
	}
	return &caseListedCluster{BlobCluster: cluster, blobs: self}, nil
}

type caseListedCluster struct {
	sidecar.BlobCluster
	blobs *caseListedBlobs
}

func (self *caseListedCluster) List(ctx context.Context, keyPrefix string, startAfter string, limit int) ([]*sidecar.BlobInfo, bool, error) {
	self.blobs.listCounts[self.ClusterId()] += 1
	return self.BlobCluster.List(ctx, keyPrefix, startAfter, limit)
}

// A case may leave tens of thousands of objects, so one listing of a store both counts them and says whose each is.
func TestCaseCloseMetadataListsAStoreOnce(t *testing.T) {
	fake := NewFakeBlobs(nil, nil, nil, nil)
	putTestObject(t, fake, "meta-1", "gkm/rk/ab/cd")
	putTestObject(t, fake, "meta-1", "weather/today")
	putTestObject(t, fake, "seg-1", "seg/ab/cd")
	blobs := &caseListedBlobs{BlobStore: fake, listCounts: map[string]int{}}
	looked := 0
	recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMetadata, func(caseClose *CaseClose) {
		families := []*CaseRedisFamily{{Pattern: regexp.MustCompile(`weather`), Earlier: "server"}}
		caseClose.GuardStores("world", families, func(ctx context.Context) (*SchemaGuardStores, []*SchemaGuardCommunityNetwork, error) {
			return &SchemaGuardStores{Blobs: blobs, RedisKeys: []string{"weather"}}, nil, nil
		})
		// read after the stores are
		caseClose.Probe(CaseCheckMetadata, "after", func(ctx context.Context) (*CaseReading, error) {
			caseClose.stateLock.Lock()
			defer caseClose.stateLock.Unlock()
			looked = caseClose.receiptWithLock(CaseCheckMetadata).Looked["world: objects"]
			reading := NewCaseReading()
			reading.Looked("receipts", 1)
			return reading, nil
		})
	})
	requireCaseErrors(t, "a store with an object of no family", recorder, "object family weather/ is in no row")
	if looked != 3 {
		t.Errorf("the receipt says %d objects, want 3", looked)
	}
	for _, clusterId := range []string{"meta-1", "seg-1"} {
		if count := blobs.listCounts[clusterId]; count != 1 {
			t.Errorf("cluster %s was listed %d times, want once", clusterId, count)
		}
	}
}

func TestCaseCloseOnceFindsAnEffectLostTwiceOrNeverDone(t *testing.T) {
	for _, check := range []struct {
		name  string
		did   func(effects *CaseEffects)
		reads bool
		keys  []string
		wants []string
	}{
		{"each once", func(effects *CaseEffects) {
			effects.Did("push", "a")
			effects.Did("push", "a")
			effects.Did("push", "b")
		}, true, []string{"b", "a"}, nil},
		{"one lost", func(effects *CaseEffects) { effects.Did("push", "a") }, true, nil, []string{"push a landed 0 times, want 1"}},
		{"one twice", func(effects *CaseEffects) { effects.Did("push", "a") }, true, []string{"a", "a"}, []string{"push a landed 2 times, want 1"}},
		{"one nobody did", func(effects *CaseEffects) { effects.Did("push", "a") }, true, []string{"a", "c"}, []string{"push c landed 1 times, and the case never did it"}},
		{"a refused one", func(effects *CaseEffects) { effects.Refused("push", "a") }, true, []string{"a"}, []string{"push a landed 1 times, want 0"}},
		{"done and refused", func(effects *CaseEffects) { effects.Did("push", "a"); effects.Refused("push", "a") }, true, []string{"a"}, []string{"contradicts itself"}},
		{"taken back", func(effects *CaseEffects) { effects.Did("push", "a"); effects.Undid("push", "a") }, true, nil, nil},
		{"taken back and still there", func(effects *CaseEffects) { effects.Did("push", "a"); effects.Undid("push", "a") }, true, []string{"a"}, []string{"push a landed 1 times, want 0"}},
		{"taken back and never done", func(effects *CaseEffects) { effects.Undid("push", "a") }, true, nil, []string{"contradicts itself"}},
		{"nothing reads it", func(effects *CaseEffects) { effects.Did("push", "a") }, false, nil, []string{"nothing reads where they land"}},
		{"nothing done", func(effects *CaseEffects) {}, true, nil, []string{"looked at no push the case did"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckOnce, func(caseClose *CaseClose) {
			check.did(caseClose.Effects())
			if check.reads {
				caseClose.Effects().Read("push", func(ctx context.Context) ([]string, error) { return check.keys, nil })
			}
			caseClose.TurnOn(CaseCheckOnce)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseMoneyReconcilesALedger(t *testing.T) {
	call := func(id string, cause string, account string, amount int64) *CaseLedgerLine {
		return &CaseLedgerLine{Id: id, Cause: cause, Account: account, Amount: amount}
	}
	for _, check := range []struct {
		name    string
		lines   []*CaseLedgerLine
		amounts map[string]int64
		wants   []string
	}{
		{"exact", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "dana", -30)}, map[string]int64{"dana": 1070}, nil},
		{"a credit twice", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "dana", -30), call("3", "pay", "dana", 100)}, map[string]int64{"dana": 1170}, []string{"pay has 2 lines"}},
		{"a line twice", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("1", "ask", "dana", -30)}, map[string]int64{"dana": 1070}, []string{"holds line 1 twice"}},
		{"a refused call charged", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "dana", -30), call("3", "refused", "dana", -5)}, map[string]int64{"dana": 1065}, []string{"refused has 1 lines"}},
		{"the wrong network", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "sam", -30)}, map[string]int64{"dana": 1100}, []string{"moves sam, an account outside the case", "ask moved -30 nanodollars on sam, want -30 on dana"}},
		{"one off", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "dana", -30)}, map[string]int64{"dana": 1069}, []string{"dana holds 1069 nanodollars", "come to 1070"}},
		{"a wrong amount", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "dana", -31)}, map[string]int64{"dana": 1069}, []string{"ask moved -31"}},
		{"a cause nobody did", []*CaseLedgerLine{call("1", "pay", "dana", 100), call("2", "ask", "dana", -30), call("3", "gift", "dana", 1)}, map[string]int64{"dana": 1071}, []string{"for gift, which the case never did"}},
		{"nothing written", nil, map[string]int64{"dana": 1000}, []string{"pay has 0 lines", "ask has 0 lines"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			ledger := caseClose.Ledgers().Add("compute", "nanodollars", func(ctx context.Context) (*CaseLedgerState, error) {
				return &CaseLedgerState{Lines: check.lines, OpeningAmounts: map[string]int64{"dana": 1000}, Amounts: check.amounts}, nil
			})
			ledger.Moves("pay", "dana", 100)
			ledger.Moves("ask", "dana", -30)
			ledger.MovesNothing("refused", "dana")
			caseClose.TurnOn(CaseCheckMoney)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseMoneyHoldsAMeterToTheBytesTheCaseKnows(t *testing.T) {
	for _, check := range []struct {
		name   string
		least  int64
		amount int64
		holds  int64
		wants  []string
	}{
		{"what carried them counts too", 100, -140, 860, nil},
		{"exactly them", 100, -100, 900, nil},
		{"less than the person sent", 100, -99, 901, []string{"evs dana moved -99 bytes on dana, want at least -100 on dana"}},
		{"a credit", 100, 140, 1140, []string{"moved 140 bytes"}},
		{"the balance is off by one", 100, -140, 861, []string{"dana holds 861 bytes"}},
		{"a least of nothing", 0, -140, 860, []string{"evs dana has 1 lines"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			ledger := caseClose.Ledgers().Add("transfer", "bytes", func(ctx context.Context) (*CaseLedgerState, error) {
				return &CaseLedgerState{
					Lines:          []*CaseLedgerLine{{Id: "1", Cause: "evs dana", Account: "dana", Amount: check.amount}},
					OpeningAmounts: map[string]int64{"dana": 1000}, Amounts: map[string]int64{"dana": check.holds},
				}, nil
			})
			ledger.DrawsAtLeast("evs dana", "dana", check.least)
			caseClose.TurnOn(CaseCheckMoney)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseMoneyBoundsWhatACauseMayDraw(t *testing.T) {
	for _, check := range []struct {
		name    string
		most    int64
		amounts []int64
		holds   int64
		wants   []string
	}{
		{"nothing, over a direct path", 100, nil, 1000, nil},
		{"some of it", 100, []int64{-40}, 960, nil},
		{"all of it", 100, []int64{-100}, 900, nil},
		{"more than it may", 100, []int64{-101}, 899, []string{"relay dana moved -101 bytes on dana, want at most -100 on dana"}},
		{"a credit", 100, []int64{40}, 1040, []string{"moved 40 bytes"}},
		{"twice", 100, []int64{-40, -40}, 920, []string{"relay dana has 2 lines"}},
		{"the balance is off by one", 100, []int64{-40}, 961, []string{"dana holds 961 bytes"}},
		{"the balance moved with no line", 100, nil, 960, []string{"dana holds 960 bytes"}},
		{"a most of nothing", 0, []int64{-40}, 960, []string{"relay dana has 1 lines"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			ledger := caseClose.Ledgers().Add("transfer", "bytes", func(ctx context.Context) (*CaseLedgerState, error) {
				state := &CaseLedgerState{OpeningAmounts: map[string]int64{"dana": 1000}, Amounts: map[string]int64{"dana": check.holds}}
				for index, amount := range check.amounts {
					state.Lines = append(state.Lines, &CaseLedgerLine{Id: string(rune('1' + index)), Cause: "relay dana", Account: "dana", Amount: amount})
				}
				return state, nil
			})
			if ledger.Says("relay dana") {
				t.Errorf("%s: the ledger says what a cause moves before the case does", check.name)
			}
			ledger.DrawsAtMost("relay dana", "dana", check.most)
			if !ledger.Says("relay dana") {
				t.Errorf("%s: the ledger does not say what the case said", check.name)
			}
			caseClose.TurnOn(CaseCheckMoney)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// A line and its balance that were both raised by a meter that counted twice agree with one another, and not with what
// passed.
func TestCaseCloseMoneyHoldsADrawToWhatPassed(t *testing.T) {
	for _, check := range []struct {
		name   string
		draw   int64
		passed map[string]int64
		wants  []string
	}{
		{"what passed", 140, map[string]int64{"evs dana": 140}, nil},
		{"less, which a service lost as it stopped", 120, map[string]int64{"evs dana": 140}, []string{"evs dana drew 120 bytes on the transfer ledger, and 140 were counted for it where they passed"}},
		{"twice what passed", 280, map[string]int64{"evs dana": 140}, []string{"evs dana drew 280 bytes on the transfer ledger, and 140 were counted for it where they passed"}},
		{"a meter nothing else counts", 280, nil, nil},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			ledger := caseClose.Ledgers().Add("transfer", "bytes", func(ctx context.Context) (*CaseLedgerState, error) {
				return &CaseLedgerState{
					Lines:          []*CaseLedgerLine{{Id: "1", Cause: "evs dana", Account: "dana", Amount: -check.draw}},
					OpeningAmounts: map[string]int64{"dana": 1000}, Amounts: map[string]int64{"dana": 1000 - check.draw},
					CauseDraws: check.passed,
				}, nil
			})
			ledger.DrawsAtLeast("evs dana", "dana", 100)
			caseClose.TurnOn(CaseCheckMoney)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseMoneyRefusesTwoAccountsOfOneCause(t *testing.T) {
	for _, check := range []struct {
		name   string
		second int64
		wants  []string
	}{
		{"the same again", -30, nil},
		{"another amount", -60, []string{"the case says two different things of ask on the compute ledger"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			ledger := caseClose.Ledgers().Add("compute", "nanodollars", func(ctx context.Context) (*CaseLedgerState, error) {
				return &CaseLedgerState{
					Lines:          []*CaseLedgerLine{{Id: "1", Cause: "ask", Account: "dana", Amount: -30}},
					OpeningAmounts: map[string]int64{"dana": 100}, Amounts: map[string]int64{"dana": 70},
				}, nil
			})
			ledger.Moves("ask", "dana", -30)
			ledger.Moves("ask", "dana", check.second)
			caseClose.TurnOn(CaseCheckMoney)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseMoneyReadsALedgerOnceTheCaseHasClosed(t *testing.T) {
	for _, check := range []struct {
		name  string
		holds int64
		wants []string
	}{
		{"settled as the service stopped", 860, nil},
		{"off by one", 861, []string{"dana holds 861 bytes"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) {
			var state *CaseLedgerState
			ledger := caseClose.Ledgers().AddAfter("transfer", "bytes", func(ctx context.Context) (*CaseLedgerState, error) {
				if state == nil {
					return nil, errors.New("the service still holds a lease")
				}
				return state, nil
			})
			ledger.DrawsAtLeast("evs dana", "dana", 100)
			caseClose.TurnOn(CaseCheckMoney)
			// what the case opens closes before the close's own last step
			caseClose.reporter.Cleanup(func() {
				state = &CaseLedgerState{
					Lines:          []*CaseLedgerLine{{Id: "1", Cause: "evs dana", Account: "dana", Amount: -140}},
					OpeningAmounts: map[string]int64{"dana": 1000}, Amounts: map[string]int64{"dana": check.holds},
				}
			})
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
	recorder := caseCloseOf(t, caseTestSettings(), CaseCheckMoney, func(caseClose *CaseClose) { caseClose.TurnOn(CaseCheckMoney) })
	requireCaseErrors(t, "no ledger at all", recorder, "looked at no ledgers")
}

func TestCaseCloseRecordTakesOneEntryADeviceWritesOnItsOwnTime(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	run := &CaseRecordEntry{Kind: "run", Key: "1", Verify: verified}
	card := &CaseRecordEntry{Kind: "card", Key: "phone", Verify: verified}
	danas := &CaseRecordEntry{Kind: "card", Key: "phone", Of: "dana", Verify: verified}
	sams := &CaseRecordEntry{Kind: "card", Key: "laptop", Of: "sam", Verify: verified}
	for _, check := range []struct {
		name    string
		reason  string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"one of each person's", "a device writes its card when it is idle", []*CaseRecordEntry{danas, run, sams}, nil},
		{"two of one person's", "a device writes its card when it is idle", []*CaseRecordEntry{danas, sams, run, sams}, []string{"holds [run 1, card laptop], want [run 1]"}},
		{"it came", "a device writes its card when it is idle", []*CaseRecordEntry{card, run}, nil},
		{"it did not", "a device writes its card when it is idle", []*CaseRecordEntry{run}, nil},
		{"it came twice", "a device writes its card when it is idle", []*CaseRecordEntry{card, run, card}, []string{"holds [run 1, card phone], want [run 1]"}},
		{"it carries no evidence", "a device writes its card when it is idle", []*CaseRecordEntry{{Kind: "card", Key: "phone"}, run}, []string{"card phone carries no evidence"}},
		{"no reason", " ", []*CaseRecordEntry{card, run}, []string{"holds [card phone, run 1], want [run 1]"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.Holds("run", "1")
			record.MayHold("card", check.reason)
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseRecordHoldsWhatTheCaseStatesThoughItMayComeOnItsOwnTime(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	danas := &CaseRecordEntry{Kind: "card", Key: "phone", Of: "dana", Verify: verified}
	sams := &CaseRecordEntry{Kind: "card", Key: "laptop", Of: "sam", Verify: verified}
	for _, check := range []struct {
		name    string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"it came", []*CaseRecordEntry{danas}, nil},
		{"it came beside another person's", []*CaseRecordEntry{sams, danas}, nil},
		{"it did not", nil, []string{"holds [], want [card phone]"}},
		{"another person's came instead", []*CaseRecordEntry{sams}, []string{"holds [], want [card phone]"}},
		{"it came twice", []*CaseRecordEntry{danas, danas}, []string{"holds [card phone, card phone], want [card phone]"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.MayHold("card", "a device writes its card when it is idle")
			record.Holds("card", "phone")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// Of the approvals a record holds, only the one a device files of itself may come on its own time.
func TestCaseCloseRecordTakesOnlySomeOfAKindOnTheirOwnTime(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	own := &CaseRecordEntry{Kind: "approval", Key: "by phone", MayKind: "approval of itself", Of: "phone", Verify: verified}
	tablets := &CaseRecordEntry{Kind: "approval", Key: "by tablet", MayKind: "approval of itself", Of: "tablet", Verify: verified}
	other := &CaseRecordEntry{Kind: "approval", Key: "by phone", Verify: verified}
	for _, check := range []struct {
		name    string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"one of each device", []*CaseRecordEntry{own, tablets}, nil},
		{"two of one device", []*CaseRecordEntry{own, own}, []string{"holds [approval by phone], want []"}},
		{"another approval", []*CaseRecordEntry{other}, []string{"holds [approval by phone], want []"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.HoldsNothing("nobody decides anything")
			record.MayHold("approval of itself", "a device approves itself once it is seated")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// A case that states an approval still has a device's approval of itself come on its own time beside it, by the same
// device or not, and takes that one for the stated where no other came.
func TestCaseCloseRecordTellsAStatedEntryFromOneOnItsOwnTime(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	own := &CaseRecordEntry{Kind: "approval", Key: "by phone", MayKind: "approval of itself", Of: "phone", Verify: verified}
	other := &CaseRecordEntry{Kind: "approval", Key: "by phone", Verify: verified}
	for _, check := range []struct {
		name    string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"the stated one alone", []*CaseRecordEntry{other}, nil},
		{"its own after the stated one", []*CaseRecordEntry{other, own}, nil},
		{"its own before the stated one", []*CaseRecordEntry{own, other}, nil},
		{"its own was the stated one", []*CaseRecordEntry{own}, nil},
		{"two of its own beside the stated one", []*CaseRecordEntry{other, own, own}, []string{"holds [approval by phone, approval by phone], want [approval by phone]"}},
		{"two that are not its own", []*CaseRecordEntry{other, other}, []string{"holds [approval by phone, approval by phone], want [approval by phone]"}},
		{"none", nil, []string{"holds [], want [approval by phone]"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.Holds("approval", "by phone")
			record.MayHold("approval of itself", "a device approves itself once it is seated")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

// An entry that may stand anywhere must still be there, as often as the case says, and leaves the others their order.
func TestCaseCloseRecordHoldsAnEntryAnywhere(t *testing.T) {
	entry := func(kind string, key string) *CaseRecordEntry {
		return &CaseRecordEntry{Kind: kind, Key: key, Verify: func(ctx context.Context) error { return nil }}
	}
	first, second, own := entry("run", "1"), entry("run", "2"), entry("repo", "by phone")
	for _, check := range []struct {
		name    string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"where the case says it", []*CaseRecordEntry{first, own, second}, nil},
		{"before the others", []*CaseRecordEntry{own, first, second}, nil},
		{"after the others", []*CaseRecordEntry{first, second, own}, nil},
		{"not there", []*CaseRecordEntry{first, second}, []string{"holds [run 1, run 2], want [run 1, repo by phone, run 2]"}},
		{"twice", []*CaseRecordEntry{own, first, second, own}, []string{"holds [repo by phone, run 1, run 2, repo by phone], want [run 1, repo by phone, run 2]"}},
		{"the others out of their order", []*CaseRecordEntry{second, own, first}, []string{"holds [run 2, repo by phone, run 1], want [run 1, repo by phone, run 2]"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.Holds("run", "1")
			record.HoldsAnywhere("repo", "by phone")
			record.Holds("run", "2")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseRecordHoldsNothingOnlyWhereTheCaseSaysWhy(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	run := &CaseRecordEntry{Kind: "run", Key: "1", Verify: verified}
	card := &CaseRecordEntry{Kind: "card", Key: "phone", Verify: verified}
	for _, check := range []struct {
		name    string
		reason  string
		entries []*CaseRecordEntry
		readErr error
		wants   []string
	}{
		{"nothing there", "another person's", nil, nil, nil},
		{"a card on its own time", "another person's", []*CaseRecordEntry{card}, nil, nil},
		{"a run there", "another person's", []*CaseRecordEntry{run}, nil, []string{"holds [run 1], want []"}},
		{"it did not read", "another person's", nil, errors.New("no route"), []string{"did not read: no route"}},
		{"no reason", "", nil, nil, []string{"looked at no vault entries the case made"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, check.readErr })
			record.HoldsNothing(check.reason)
			record.MayHold("card", "a device writes its card when it is idle")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseRecordHoldsTheOrderTheEvidenceAndNothingElse(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	for _, check := range []struct {
		name    string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"in order", []*CaseRecordEntry{{Kind: "run", Key: "1", Verify: verified}, {Kind: "approval", Key: "2", Verify: verified}}, nil},
		{"out of order", []*CaseRecordEntry{{Kind: "approval", Key: "2", Verify: verified}, {Kind: "run", Key: "1", Verify: verified}}, []string{"holds [approval 2, run 1], want [run 1, approval 2]"}},
		{"one more", []*CaseRecordEntry{{Kind: "run", Key: "1", Verify: verified}, {Kind: "approval", Key: "2", Verify: verified}, {Kind: "run", Key: "3", Verify: verified}}, []string{"run 3]"}},
		{"no evidence", []*CaseRecordEntry{{Kind: "run", Key: "1", Verify: verified}, {Kind: "approval", Key: "2"}}, []string{"approval 2 carries no evidence"}},
		{"bad evidence", []*CaseRecordEntry{{Kind: "run", Key: "1", Verify: verified}, {Kind: "approval", Key: "2", Verify: func(ctx context.Context) error { return errors.New("the signature is another's") }}}, []string{"approval 2 does not verify: the signature is another's"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.Holds("run", "1")
			record.Holds("approval", "2")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}

func TestCaseCloseScreenHoldsEveryDeviceToWhatHappened(t *testing.T) {
	for _, check := range []struct {
		name string
		run  func(screens *CaseScreens)
		want string
	}{
		{"both say it", func(screens *CaseScreens) {
			screens.Showed("laptop", "log", "saved notes")
			screens.Says("laptop", "log", "saved")
			screens.Reads("phone", "file", func(ctx context.Context) (string, error) { return "the notes", nil })
			screens.Says("phone", "file", "notes")
		}, ""},
		{"a device is never asked", func(screens *CaseScreens) {
			screens.Device("phone")
			screens.Showed("laptop", "log", "saved")
			screens.Says("laptop", "log", "saved")
		}, "phone never has to say what happened"},
		{"it says something else", func(screens *CaseScreens) {
			screens.Showed("laptop", "log", "queued")
			screens.Says("laptop", "log", "saved")
		}, `laptop's log does not say "saved": "queued"`},
		{"an error names no next step", func(screens *CaseScreens) {
			screens.Showed("laptop", "push", "the branch moved")
			screens.SaysError("laptop", "push", "the branch moved", "git pull")
		}, `does not say "git pull"`},
		{"it was never shown", func(screens *CaseScreens) { screens.Says("laptop", "log", "saved") }, "laptop never showed its log"},
		{"the surface does not answer", func(screens *CaseScreens) {
			screens.Reads("phone", "file", func(ctx context.Context) (string, error) { return "", errors.New("locked") })
			screens.Says("phone", "file", "notes")
		}, "phone does not show its file: locked"},
		{"an empty part", func(screens *CaseScreens) {
			screens.Showed("laptop", "log", "saved")
			screens.Says("laptop", "log", "")
		}, "an empty part is asked"},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckScreen, func(caseClose *CaseClose) {
			check.run(caseClose.Screens())
			for _, device := range []string{"tablet", "laptop", "builder", "tablet"} {
				caseClose.Screens().Admitted(device)
			}
			caseClose.TurnOn(CaseCheckScreen)
		})
		// every check asks the laptop or the phone, and none the other two
		unasked := `"screens: admitted and never asked what they show":"builder, `
		if logs := strings.Join(recorder.logs, "\n"); !strings.Contains(logs, unasked) || strings.Contains(logs, unasked+"tablet, tablet") {
			t.Errorf("%s: the receipt does not name the devices nobody asked: %s", check.name, logs)
		}
		if check.want == "" {
			requireCaseErrors(t, check.name, recorder)
		} else {
			requireCaseErrors(t, check.name, recorder, check.want)
		}
	}
}

func TestCaseCloseSurprisesTellsWhatTheCaseCaused(t *testing.T) {
	for _, check := range []struct {
		name string
		run  func(surprises *CaseSurprises)
		want string
	}{
		{"quiet", func(surprises *CaseSurprises) { surprises.LogLine("evs", "I1221 10:00:00.000000 1 run.go:1] ready") }, ""},
		{"an error", func(surprises *CaseSurprises) {
			surprises.LogLine("evs", "E1221 10:00:00.000000 1 run.go:1] the store is down")
		}, "error from evs: E1221 10:00:00.000000 1 run.go:1] the store is down"},
		{"a watchdog", func(surprises *CaseSurprises) {
			surprises.LogLine("exchange", "I1221 10:00:00.000000 1 transport.go:1] [peerconn]teardown stalled for 5s at close")
		}, "watchdog from exchange"},
		{"a panic a service recovered from", func(surprises *CaseSurprises) {
			surprises.LogLine("services", `I1221 10:00:00.000000 1 trace.go:188] Unexpected error: {"error":"no rows"}`)
		}, `error from services: I1221 10:00:00.000000 1 trace.go:188] Unexpected error: {"error":"no rows"}`},
		{"a daemon that says little", func(surprises *CaseSurprises) { surprises.DaemonLine("daemon", "I ready, and Errors are none") }, ""},
		{"a daemon's error", func(surprises *CaseSurprises) { surprises.DaemonLine("daemon", "E the store is down") }, "error from daemon: E the store is down"},
		{"a daemon's error by glog", func(surprises *CaseSurprises) {
			surprises.DaemonLine("daemon", "E1221 10:00:00.000000 1 run.go:1] the store is down")
		}, "error from daemon: E1221"},
		{"a panic a daemon recovered from", func(surprises *CaseSurprises) {
			surprises.DaemonLine("daemon", `W Unexpected error: {"error":"no rows"}`)
		}, `error from daemon: W Unexpected error: {"error":"no rows"}`},
		{"a daemon that ended in a panic", func(surprises *CaseSurprises) { surprises.DaemonLine("daemon", "panic: no rows") }, "error from daemon: panic: no rows"},
		{"a daemon's watchdog", func(surprises *CaseSurprises) {
			surprises.DaemonLine("daemon", "W [peerconn]teardown stalled for 5s at close")
		}, "watchdog from daemon"},
		{"an alarm", func(surprises *CaseSurprises) { surprises.Alarm("phone", "evs_alarm", "the store lost a pack") }, "alarm from phone: evs_alarm the store lost a pack"},
		{"an alarm the case caused", func(surprises *CaseSurprises) {
			surprises.Expect("the case tears a pack", CaseSurpriseAlarm, "evs_alarm", 1, 1)
			surprises.Alarm("phone", "evs_alarm", "the store lost a pack")
		}, ""},
		{"one the case promised and never came", func(surprises *CaseSurprises) {
			surprises.Expect("the case tears a pack", CaseSurpriseAlarm, "evs_alarm", 1, 1)
			surprises.LogLine("evs", "I1221 10:00:00.000000 1 run.go:1] ready")
		}, `0 alarms match "evs_alarm", want 1 to 1`},
		{"more than the case caused", func(surprises *CaseSurprises) {
			surprises.Expect("the case tears a pack", CaseSurpriseAlarm, "evs_alarm", 1, 1)
			surprises.Alarm("phone", "evs_alarm", "one")
			surprises.Alarm("phone", "evs_alarm", "two")
		}, `2 alarms match "evs_alarm", want 1 to 1`},
		{"which ones were more than the case caused", func(surprises *CaseSurprises) {
			surprises.Expect("the case tears a pack", CaseSurpriseAlarm, "evs_alarm", 1, 1)
			surprises.Alarm("phone", "evs_alarm", "one")
			surprises.Alarm("desk", "evs_alarm", "two")
		}, "counted: alarm from desk: evs_alarm two (at "},
		{"another kind matches nothing", func(surprises *CaseSurprises) {
			surprises.Expect("the case tears a pack", CaseSurpriseAlarm, "store", 1, 1)
			surprises.Error("evs", "the store is down")
		}, "error from evs: the store is down"},
		{"a source that said nothing", func(surprises *CaseSurprises) { surprises.Listen("evs", false) }, "looked at no evs"},
		{"a source that may be silent", func(surprises *CaseSurprises) { surprises.Listen("phone", true) }, ""},
		{"a source that did not read", func(surprises *CaseSurprises) {
			surprises.Listen("phone", true)
			surprises.Collect(func(ctx context.Context) error { return errors.New("the log is gone") })
		}, "a source did not read: the log is gone"},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckSurprises, func(caseClose *CaseClose) {
			check.run(caseClose.Surprises())
			caseClose.TurnOn(CaseCheckSurprises)
		})
		if check.want == "" {
			requireCaseErrors(t, check.name, recorder)
		} else {
			requireCaseErrors(t, check.name, recorder, check.want)
		}
	}
	surprises := newCaseSurprises(NewCaseLog())
	if err := surprises.Expect("", CaseSurpriseAlarm, "evs_alarm", 1, 1); !errors.Is(err, ErrCaseUnscripted) {
		t.Errorf("an expectation with no reason answered %v", err)
	}
	if err := surprises.Expect("why", CaseSurpriseAlarm, "(", 1, 1); err == nil {
		t.Error("an expectation with a broken pattern was taken")
	}
}

// The rule for every case is asked of each error with the time it was said, and of nothing else: what the case itself
// promised to cause counts as that, what it only allows comes after the rule, and a line without a time is a surprise.
func TestCaseCloseSurprisesAsksTheRuleOfEachErrorWithATime(t *testing.T) {
	const ended = "the ordinary end of a peer that went away"
	at := time.Now().Add(-time.Minute).Truncate(time.Microsecond)
	header := at.Format("0102 15:04:05.000000") + " 1 run.go:1] "
	for _, check := range []struct {
		name string
		run  func(surprises *CaseSurprises)
		want string
	}{
		{"a line the rule explains", func(surprises *CaseSurprises) { surprises.LogLine("services", "E"+header+"no contract") }, ""},
		{"a line it does not", func(surprises *CaseSurprises) { surprises.LogLine("services", "E"+header+"the store is down") }, "the store is down"},
		{"a daemon's line, which has no time", func(surprises *CaseSurprises) { surprises.DaemonLine("daemon", "E no contract") }, "error from daemon: E no contract"},
		{"a watchdog's line", func(surprises *CaseSurprises) {
			surprises.LogLine("services", "I"+header+"[peerconn]no contract: teardown stalled for 5s at close")
		}, "watchdog from services"},
		{"an alarm", func(surprises *CaseSurprises) { surprises.Alarm("phone", "evs_alarm", "no contract") }, "alarm from phone: evs_alarm no contract"},
		{"what the case promised", func(surprises *CaseSurprises) {
			surprises.Expect("the case cuts a peer off", CaseSurpriseError, "no contract", 1, 1)
			surprises.LogLine("services", "E"+header+"no contract")
		}, ""},
		{"what the case allows", func(surprises *CaseSurprises) {
			surprises.Expect("the case may cut a peer off", CaseSurpriseError, "no contract", 0, 1)
			surprises.LogLine("services", "E"+header+"no contract")
			surprises.LogLine("services", "E"+header+"no contract")
		}, ""},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckSurprises, func(caseClose *CaseClose) {
			caseClose.Surprises().Explain(func(text string, said time.Time) string {
				if strings.HasSuffix(text, "no contract") && said.Equal(at) {
					return ended
				}
				return ""
			})
			check.run(caseClose.Surprises())
			caseClose.TurnOn(CaseCheckSurprises)
		})
		if check.want == "" {
			requireCaseErrors(t, check.name, recorder)
		} else {
			requireCaseErrors(t, check.name, recorder, check.want)
		}
	}
}

// A header has no year: a line of last December read in January is last year's.
func TestCaseLogLineTimeOverTheYearsEnd(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 20, 0, time.Local)
	for line, want := range map[string]time.Time{
		"E1231 23:59:50.250000 1 run.go:1] no contract": time.Date(2026, 12, 31, 23, 59, 50, 250000000, time.Local),
		"I0101 00:00:10.000001 1 run.go:1] ready":       time.Date(2027, 1, 1, 0, 0, 10, 1000, time.Local),
		"E no contract":     {},
		"E1399 no contract": {},
	} {
		if at := CaseLogLineTime(line, now); !at.Equal(want) {
			t.Errorf("%q was said at %s, want %s", line, at, want)
		}
	}
}

func TestCaseCloseLeftoversFindsEachKindOfThingLeft(t *testing.T) {
	for _, check := range []struct {
		name string
		// leaves something, and returns what takes it away once the close has read it
		leave func(root string, caseClose *CaseClose) func()
		want  string
	}{
		{"nothing", func(root string, caseClose *CaseClose) func() { return func() {} }, ""},
		{"a goroutine", func(root string, caseClose *CaseClose) func() {
			started, release := make(chan struct{}), make(chan struct{})
			go caseTestParked(started, release)
			<-started
			return func() { close(release) }
		}, "caseTestParked"},
		{"a listener", func(root string, caseClose *CaseClose) func() {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			return func() { listener.Close() }
		}, "1 left, listener: tcp 127.0.0.1:"},
		{"a datagram socket", func(root string, caseClose *CaseClose) func() {
			packet, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			return func() { packet.Close() }
		}, "1 left, listener: udp 127.0.0.1:"},
		{"a process", func(root string, caseClose *CaseClose) func() {
			command := exec.Command("/bin/sh", "-c", "read line")
			input, err := command.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			return func() {
				input.Close()
				command.Wait()
			}
		}, "1 left, process: "},
		{"a file", func(root string, caseClose *CaseClose) func() {
			if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("notes"), 0600); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, "1 left, file: "},
		{"a key file", func(root string, caseClose *CaseClose) func() {
			if err := os.WriteFile(filepath.Join(root, "identity"), []byte("-----BEGIN PRIVATE KEY-----\n"), 0600); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, "1 left, key file or certificate: "},
		{"a file of the process's own", func(root string, caseClose *CaseClose) func() {
			if err := os.Mkdir(filepath.Join(root, "cache"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "cache", "entry"), []byte("entry"), 0600); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, ""},
		{"a lease", func(root string, caseClose *CaseClose) func() {
			caseClose.Leftovers().Gone("lease", func(ctx context.Context) ([]string, error) { return []string{"{repo}lease"}, nil })
			return func() {}
		}, "1 left, lease: {repo}lease"},
		{"a store that does not answer", func(root string, caseClose *CaseClose) func() {
			caseClose.Leftovers().Gone("lease", func(ctx context.Context) ([]string, error) { return nil, errors.New("no route") })
			return func() {}
		}, "the case's lease did not read: no route"},
	} {
		settings := caseTestLeftoversSettings(t)
		settings.Leftovers.SharedPathReasons["cache"] = "every case shares it"
		recorder := &caseRecorder{}
		caseClose := NewCaseClose(recorder, "CASE-1", settings)
		for _, other := range CaseChecks() {
			if other != CaseCheckLeftovers {
				caseClose.LeaveOut(other, "this test is of what is left")
			}
		}
		caseClose.TurnOn(CaseCheckLeftovers)
		clear := check.leave(settings.Leftovers.RootDirectories[0], caseClose)
		caseClose.CheckWorld(t.Context())
		recorder.end()
		clear()
		if check.want == "" {
			requireCaseErrors(t, check.name, recorder)
		} else {
			requireCaseErrors(t, check.name, recorder, check.want)
		}
	}
}

func TestCaseCloseLeftoversTakesASharedWorkerOnlyAtRest(t *testing.T) {
	for _, check := range []struct {
		name   string
		shared *CaseSharedGoroutine
		want   []string
	}{
		{"at rest", &CaseSharedGoroutine{Frame: "sidecartest.caseTestParked", Rest: "chan receive", Reason: "a worker"}, nil},
		{"anywhere", &CaseSharedGoroutine{Frame: "sidecartest.caseTestParked", Reason: "a worker"}, nil},
		{"still at work", &CaseSharedGoroutine{Frame: "sidecartest.caseTestParked", Rest: "select", Reason: "a worker"}, []string{"1 left, goroutine"}},
		{"another's", &CaseSharedGoroutine{Frame: "sidecartest.anotherWorker", Rest: "chan receive", Reason: "a worker"}, []string{"1 left, goroutine"}},
	} {
		settings := caseTestLeftoversSettings(t)
		settings.Leftovers.SharedGoroutines = append(settings.Leftovers.SharedGoroutines, check.shared)
		started, release := make(chan struct{}), make(chan struct{})
		recorder := caseCloseOf(t, settings, CaseCheckLeftovers, func(caseClose *CaseClose) {
			go caseTestParked(started, release)
			<-started
			caseClose.TurnOn(CaseCheckLeftovers)
		})
		close(release)
		requireCaseErrors(t, check.name, recorder, check.want...)
	}
	waited := "goroutine 7 [chan receive, 2 minutes]:\nmodel.worker()"
	if shared := (&CaseSharedGoroutine{Frame: "model.worker", Rest: "chan receive"}); !shared.owns(waited) {
		t.Error("a worker that has waited for minutes is not at rest")
	}
}

func TestCaseCloseLeftoversNeedsRoots(t *testing.T) {
	settings := caseTestLeftoversSettings(t)
	settings.Leftovers.RootDirectories = nil
	recorder := caseCloseOf(t, settings, CaseCheckLeftovers, func(caseClose *CaseClose) { caseClose.TurnOn(CaseCheckLeftovers) })
	requireCaseErrors(t, "no root", recorder, "looked at no roots")
}

// Stays parked, named in its own stack, until release closes.
func caseTestParked(started chan<- struct{}, release <-chan struct{}) {
	close(started)
	<-release
}

func TestCaseCloseLeftoversWaitsForWhatIsStillGoing(t *testing.T) {
	settings := caseTestLeftoversSettings(t)
	settings.SettleTimeout = 30 * time.Second
	started, release := make(chan struct{}), make(chan struct{})
	reads := 0
	recorder := caseCloseOf(t, settings, CaseCheckLeftovers, func(caseClose *CaseClose) {
		go caseTestParked(started, release)
		<-started
		caseClose.Leftovers().Gone("reads", func(ctx context.Context) ([]string, error) {
			// the first look finds the goroutine parked, and lets it go
			if reads += 1; reads == 1 {
				close(release)
			}
			return nil, nil
		})
		caseClose.TurnOn(CaseCheckLeftovers)
	})
	requireCaseErrors(t, "a goroutine on its way out", recorder)
	if reads < 2 {
		t.Errorf("the close looked %d times", reads)
	}
}

func TestCaseLeftoversCountsOrphansOnlyWhereItIsTold(t *testing.T) {
	leftovers := newCaseLeftovers(NewCaseLog(), DefaultCaseLeftoversSettings())
	leftovers.startPidProcesses = map[int]*caseProcess{40: {pid: 40, parentPid: 1, command: "store"}}
	pidProcesses := map[int]*caseProcess{
		40: {pid: 40, parentPid: 1, command: "store"},
		50: {pid: 50, parentPid: 1, command: "the test"},
		60: {pid: 60, parentPid: 50, command: "ur daemon"},
		61: {pid: 61, parentPid: 60, command: "git", zombie: true},
		70: {pid: 70, parentPid: 1, command: "ur detached"},
	}
	for _, check := range []struct {
		countOrphans bool
		want         []string
	}{
		{false, []string{"60 ur daemon", "61 git (ended, and nobody waited for it)"}},
		{true, []string{"60 ur daemon", "61 git (ended, and nobody waited for it)", "70 ur detached"}},
	} {
		leftovers.settings.CountOrphans = check.countOrphans
		names := leftovers.leftProcesses(pidProcesses, 50)
		slices.Sort(names)
		if !slices.Equal(names, check.want) {
			t.Errorf("counting orphans %t: %q, want %q", check.countOrphans, names, check.want)
		}
	}
}

// A child of the test from before the case that ends during it is not the case's, though its command line is gone. One that
// took its number is, and so is one that runs something else now.
func TestCaseLeftoversKnowsAnEarlierProcessThatEnded(t *testing.T) {
	leftovers := newCaseLeftovers(NewCaseLog(), DefaultCaseLeftoversSettings())
	leftovers.startPidProcesses = map[int]*caseProcess{
		60: {pid: 60, parentPid: 50, command: "python3 relay.py", start: "700"},
		61: {pid: 61, parentPid: 50, command: "python3 relay.py", start: "701"},
		62: {pid: 62, parentPid: 50, command: "sh worker", start: "702"},
		63: {pid: 63, parentPid: 50, command: "python3 relay.py"},
	}
	names := leftovers.leftProcesses(map[int]*caseProcess{
		60: {pid: 60, parentPid: 50, command: "python3", zombie: true, start: "700"},
		61: {pid: 61, parentPid: 50, command: "python3", zombie: true, start: "900"},
		62: {pid: 62, parentPid: 50, command: "ur daemon", start: "702"},
		63: {pid: 63, parentPid: 50, command: "python3", zombie: true},
	}, 50)
	slices.Sort(names)
	if want := []string{"61 python3 (ended, and nobody waited for it)", "62 ur daemon", "63 python3 (ended, and nobody waited for it)"}; !slices.Equal(names, want) {
		t.Errorf("left %q, want %q", names, want)
	}
}

func TestCaseCloseBoundsDumpsAStalledCase(t *testing.T) {
	settings := caseTestSettings()
	settings.Bound = 5 * time.Millisecond
	dumped := make(chan struct{})
	recorder := caseCloseOf(t, settings, CaseCheckBounds, func(caseClose *CaseClose) {
		caseClose.TurnOn(CaseCheckBounds)
		caseClose.OnStall(func() string {
			close(dumped)
			return "block evs: run 1"
		})
		<-dumped
	})
	requireCaseErrors(t, "a stalled case", recorder, "still running at its bound of 5ms", "block evs: run 1")
	if logs := strings.Join(recorder.logs, "\n"); !strings.Contains(logs, "over its bound of 5ms") {
		t.Errorf("the stalled case's bounds check logged %q", logs)
	}
	requireCaseErrors(t, "a quick case", caseCloseOf(t, caseTestSettings(), CaseCheckBounds, func(caseClose *CaseClose) {
		caseClose.TurnOn(CaseCheckBounds)
	}))
}

// What a case makes off its clock takes nothing of its bound, however long, and the receipt says how long it took. The
// clock goes on after it, and a bound that had passed before stays passed.
func TestCaseCloseTimesNothingMadeOffItsClock(t *testing.T) {
	const bound = 5 * time.Minute
	untimed := func(caseClose *CaseClose, duration time.Duration) {
		caseClose.Untimed("ur", func() {
			caseClose.Untimed("a part of it", func() { time.Sleep(duration) })
		})
	}
	for name, check := range map[string]struct {
		steps func(caseClose *CaseClose)
		over  bool
		note  string
	}{
		"a long build": {steps: func(caseClose *CaseClose) {
			time.Sleep(time.Minute)
			untimed(caseClose, time.Hour)
			time.Sleep(time.Minute)
		}, note: "ur: 1h0m0s"},
		"two builds":           {steps: func(caseClose *CaseClose) { untimed(caseClose, bound); untimed(caseClose, bound) }, note: "ur: 5m0s; ur: 5m0s"},
		"a slow case after it": {steps: func(caseClose *CaseClose) { untimed(caseClose, time.Hour); time.Sleep(bound + time.Second) }, over: true},
		"slow before and after it": {steps: func(caseClose *CaseClose) {
			time.Sleep(bound / 2)
			untimed(caseClose, time.Hour)
			time.Sleep(bound/2 + time.Second)
		}, over: true},
		"a bound that passed first": {steps: func(caseClose *CaseClose) { time.Sleep(bound + time.Second); untimed(caseClose, time.Hour) }, over: true},
	} {
		t.Log(name)
		synctest.Test(t, func(t *testing.T) {
			settings := caseTestSettings()
			settings.Bound = bound
			recorder := caseCloseOf(t, settings, CaseCheckBounds, func(caseClose *CaseClose) {
				caseClose.TurnOn(CaseCheckBounds)
				check.steps(caseClose)
			})
			if check.over {
				requireCaseErrors(t, name, recorder, "still running at its bound of 5m0s")
				return
			}
			requireCaseErrors(t, name, recorder)
			if logs := strings.Join(recorder.logs, "\n"); !strings.Contains(logs, check.note) {
				t.Errorf("the receipt names no %q:\n%s", check.note, logs)
			}
		})
	}
	// a case that ends while something of it is still being made waits for no dump
	synctest.Test(t, func(t *testing.T) {
		settings := caseTestSettings()
		settings.Bound = bound
		making, made := make(chan struct{}), make(chan struct{})
		requireCaseErrors(t, "a build the case left", caseCloseOf(t, settings, CaseCheckBounds, func(caseClose *CaseClose) {
			caseClose.TurnOn(CaseCheckBounds)
			go func() {
				defer close(made)
				caseClose.Untimed("ur", func() { close(making); time.Sleep(time.Hour) })
			}()
			<-making
		}))
		<-made
	})
}

func TestCaseCloseReplayNeedsEveryFactItNames(t *testing.T) {
	for _, check := range []struct {
		name  string
		facts map[string]string
		want  string
	}{
		{"every fact", map[string]string{"seed": "42", "ur": "ab"}, ""},
		{"an empty fact", map[string]string{"seed": "42", "ur": ""}, "holds no ur"},
		{"no fact", nil, "looked at no facts"},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckReplay, func(caseClose *CaseClose) {
			for name, value := range check.facts {
				caseClose.Replay(name, value)
			}
			caseClose.TurnOn(CaseCheckReplay)
		})
		if check.want == "" {
			requireCaseErrors(t, check.name, recorder)
		} else {
			requireCaseErrors(t, check.name, recorder, check.want)
		}
	}
}

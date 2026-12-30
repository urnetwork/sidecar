//go:build !ios_extension && !sidecar_http && !js

// A Go app that follows a folder which another device of the person's changes: how soon it has the new content, and what
// it holds after 10,000 writes at once (DESIGN-COMPUTE.md §58.5.1; CO-199; WASM-15). Both devices, evs with its hints,
// gkm and the desktops' engine are the real ones; api is sidecartest's.

package cli

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Keeps the content of every file under notes as the events say it, lists again where one asks for that, and says what it
// holds once nothing came for a while.
const testGoAppWatchProgram = `package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sync"
	"time"

	ur "github.com/urnetwork/sidecar/ur"
)

//go:wasmexport ur_start
func urStart() { ur.StandinStart(serve) }

func main() {}

var (
	stateLock sync.Mutex
	pathTexts = map[string]string{}
	// why the last read of a file failed
	pathErrs = map[string]error{}
	// how often it was told to list the folder again
	rescanCount = 0
)

// Reads files at once, sixteen at a time.
func read(paths ...string) {
	waiting := make(chan string, len(paths))
	for _, path := range paths {
		waiting <- path
	}
	close(waiting)
	readers := sync.WaitGroup{}
	for range min(16, len(paths)) {
		readers.Go(func() {
			for path := range waiting {
				text, _, err := ur.ReadFile(path)
				stateLock.Lock()
				delete(pathErrs, path)
				switch {
				case err == nil:
					pathTexts[path] = string(text)
				case errors.Is(err, fs.ErrNotExist):
					delete(pathTexts, path)
				default:
					pathErrs[path] = err
				}
				stateLock.Unlock()
			}
		})
	}
	readers.Wait()
}

func list(folder string) []string {
	entries, err := ur.ReadDir(folder)
	if err != nil {
		fmt.Println("no folder:", err)
	}
	paths := []string{}
	for _, entry := range entries {
		path := folder + "/" + entry.Name()
		if entry.IsDir() {
			paths = append(paths, list(path)...)
		} else {
			paths = append(paths, path)
		}
	}
	return paths
}

func take(event *ur.Event) {
	switch event.Op {
	case ur.Rescan:
		fmt.Println("told to list the folder again")
		began := time.Now()
		paths := list("notes")
		pathTexts = map[string]string{}
		read(paths...)
		rescanCount += 1
		fmt.Printf("read %d files in %s\n", len(paths), time.Since(began))
	case ur.Removed:
		delete(pathTexts, event.Path)
		fmt.Printf("%s %s\n", event.Op, event.Path)
	default:
		read(event.Path)
		fmt.Printf("%s %s %q\n", event.Op, event.Path, pathTexts[event.Path])
	}
}

func serve() {
	watcher, err := ur.Watch("notes")
	if err != nil {
		fmt.Println("no watch:", err)
		return
	}
	fmt.Println("watching")
	var quiet <-chan time.Time
	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				fmt.Println("no more:", watcher.Err())
				return
			}
			take(event)
			quiet = time.After(time.Second)
		case <-quiet:
			quiet = nil
			sum := sha256.New()
			for _, path := range slices.Sorted(maps.Keys(pathTexts)) {
				fmt.Fprintf(sum, "%s\n%s\n", path, pathTexts[path])
			}
			for path, err := range pathErrs {
				fmt.Printf("not read %s: %v\n", path, err)
			}
			fmt.Printf("listed again %d times\n", rescanCount)
			fmt.Printf("holds %d files %x\n", len(pathTexts), sum.Sum(nil))
		}
	}
}
`

const (
	// a change is served that soon by the network's clock (WASM-15)
	testGoAppServeTimeout = 5 * time.Second
	// the 10,000 writes, over folders that each hold no more than a folder may, and who writes one file at a time meanwhile
	testGoAppBurstFileCount   = 10000
	testGoAppBurstFolderCount = 10
	testGoAppBurstWriterCount = 20
)

// What the program says it holds of pathTexts.
func testGoAppHolds(pathTexts map[string]string) string {
	sum := sha256.New()
	for _, path := range slices.Sorted(maps.Keys(pathTexts)) {
		fmt.Fprintf(sum, "%s\n%s\n", path, pathTexts[path])
	}
	return fmt.Sprintf("holds %d files %x", len(pathTexts), sum.Sum(nil))
}

// A Go app on one device of a member's, and the other device that changes its folder.
type testGoAppWatchWorld struct {
	*testGoAppJoinWorld
	member *testMemberVaultWorld
	writer *sidecar.EvsRepo
	// what the Go app's folder notes holds, by path
	pathTexts map[string]string
}

func newTestGoAppWatchWorld(t *testing.T) *testGoAppWatchWorld {
	t.Helper()
	member, first := newTestMemberVaultNetworkWithin(t, 40*urTestTimeout)
	hosted := true
	limits := testGoAppLimits()
	limits["storage"] = 10_000_000_000
	member.net.Fakes().Quota.SetLimits(connect.Id(member.networkId), &sidecar.QuotaLimits{Tier: "pro", Limits: limits, StorageHosted: &hosted})
	member.pace = 20
	member.open(first)
	second := member.join("second", first, 0)
	// as the app and the daemon do: without it a device hears of no change of its storage
	for _, running := range []*sidecar.Sidecar{first, second} {
		remove, err := running.AddComponent(running.MemberReplica().EvsComponent())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(remove)
	}
	member.awaitVault(first, second)
	self := &testGoAppWatchWorld{member: member, pathTexts: map[string]string{}, testGoAppJoinWorld: &testGoAppJoinWorld{
		t: t, ctx: member.ctx, net: member.net, api: member.engines.Api(), running: first, evs: first.EvsClient(), await: member.await,
	}}
	self.begin()
	self.writer = second.EvsClient().Repo(self.repoId)
	member.during("the other device reads the Go app's folder", func() error {
		return member.again(func() (bool, error) {
			_, err := self.writer.List(self.ctx, &sidecar.EvsReadArgs{Path: self.name, Fresh: true})
			return true, err
		})
	})
	return self
}

// Has the other device change files in one push: a text for each path under the Go app's folder, "" to remove it.
func (self *testGoAppWatchWorld) push(pathTexts map[string]string) error {
	writes := []*sidecar.EvsPathWrite{}
	for _, path := range slices.Sorted(maps.Keys(pathTexts)) {
		write := &sidecar.EvsPathWrite{Path: self.name + "/" + path}
		if text := pathTexts[path]; text == "" {
			write.Remove = true
		} else {
			write.Content = strings.NewReader(text)
		}
		writes = append(writes, write)
	}
	for {
		// nobody else writes these files, so a conflict is a folder above them that somebody added to meanwhile
		if _, err := self.writer.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: writes}); !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT) {
			return err
		}
		self.t.Log("a push goes out again")
	}
}

// Keeps what was pushed.
func (self *testGoAppWatchWorld) wrote(pathTexts map[string]string) {
	for path, text := range pathTexts {
		if text == "" {
			delete(self.pathTexts, path)
		} else if strings.HasPrefix(path, "notes/") {
			self.pathTexts[path] = text
		}
	}
}

// Pushes, and waits until the Go app says each of lines while no more than testGoAppServeTimeout passes by the network's
// clock, the push among it. That clock goes slower than time does, so what a busy machine takes to compute is no part of
// it, and what waits for longer than that fails however fast the machine is.
func (self *testGoAppWatchWorld) served(pathTexts map[string]string, lines ...string) {
	self.t.Helper()
	const step, pause = 100 * time.Millisecond, 250 * time.Millisecond
	began, spent, stepped := time.Now(), time.Duration(0), time.Now()
	look := func() {
		if err := self.member.engines.Sync(self.ctx, self.member.networkId); err != nil {
			self.t.Fatal(err)
		}
		self.member.carryHints()
		if spent < testGoAppServeTimeout && pause <= time.Since(stepped) {
			self.net.Clock().Advance(step)
			spent, stepped = spent+step, time.Now()
		}
		time.Sleep(5 * time.Millisecond)
	}
	// the log is asked for over the daemon's socket, meanwhile the clock goes no faster
	await := self.await
	defer func() { self.await = await }()
	self.await = func(what string, done func() (bool, string)) {
		self.t.Helper()
		for {
			ok, seen := done()
			if ok {
				return
			}
			if self.ctx.Err() != nil || spent == testGoAppServeTimeout && urTestTimeout < time.Since(stepped) {
				self.t.Fatalf("%s: not in %s of the network's time; %s", what, spent, seen)
			}
			look()
		}
	}
	self.during("the change", func() error { return self.push(pathTexts) })
	self.wrote(pathTexts)
	self.await(fmt.Sprintf("the Go app serves %q", lines), func() (bool, string) {
		log := strings.Split(self.logText(), "\n")
		return !slices.ContainsFunc(lines, func(line string) bool { return !slices.Contains(log, line) }), strings.Join(log, "\n")
	})
	self.t.Logf("%q after %s of the network's time, %s in all", lines, spent, time.Since(began).Round(time.Millisecond))
}

// Waits until the Go app says that it holds what was written last. One that says something else for long won't get there.
func (self *testGoAppWatchWorld) awaitHeld() {
	self.t.Helper()
	held := testGoAppHolds(self.pathTexts)
	before, changed := "", time.Now()
	self.await("the Go app holds what was written last", func() (bool, string) {
		log := self.logText()
		newest := log[strings.LastIndex(log, "\n")+1:]
		if newest != before {
			before, changed = newest, time.Now()
		}
		if newest != held && strings.HasPrefix(newest, "holds ") && urTestTimeout < time.Since(changed) {
			self.t.Fatalf("it holds something else, want %s:\n%s", held, log)
		}
		return newest == held, log + "\nwant " + held
	})
}

// WASM-15: what another device creates, writes and removes in the folder is served by its name within 5 s, and nothing of
// a folder beside it is told. 10,000 writes at once leave the Go app with every file's last content, and it follows on.
func TestDaemonGoAppFollowsWhatAnotherDeviceWrites(t *testing.T) {
	file := buildTestGoAppFile(t, testGoAppWatchProgram)
	world := newTestGoAppWatchWorld(t)
	world.buildAndRun(file)
	world.answer("notes", sidecar.GoAppAccessRead)
	world.awaitLog("watching", 1)

	world.served(map[string]string{"notes/a": "one", "notes-of-others/a": "theirs"}, `created notes/a "one"`)
	world.served(map[string]string{"notes/a": "two"}, `written notes/a "two"`)
	world.served(map[string]string{"notes/deep/b": "three", "notes/a": ""}, `created notes/deep/b "three"`, "removed notes/a")
	world.awaitHeld()
	if log := world.logText(); strings.Contains(log, "theirs") || strings.Contains(log, "others") || !strings.Contains(log, "listed again 0 times") {
		t.Errorf("it was told of more than what changed in its folder: %s", log)
	}

	// one push of 10,000 files, and others that write files of their own while it goes out
	world.member.pace = 1
	began := time.Now()
	burst, again := map[string]string{}, map[string]string{}
	for i := range testGoAppBurstFileCount {
		path := fmt.Sprintf("notes/%02d/%04d", i%testGoAppBurstFolderCount, i)
		burst[path] = "first " + path
		switch i % 20 {
		case 7:
			again[path] = "last " + path
		case 11:
			again[path] = ""
		}
	}
	world.during("10,000 writes at once", func() error {
		errs := make([]error, 1+testGoAppBurstWriterCount)
		writers := sync.WaitGroup{}
		writers.Go(func() { errs[0] = world.push(burst) })
		for i := range testGoAppBurstWriterCount {
			writers.Go(func() {
				path := fmt.Sprintf("%s/notes/single/%d", world.name, i)
				for _, text := range []string{"first", "last"} {
					_, err := world.writer.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(text), Size: int64(len(text))})
					errs[1+i] = errors.Join(errs[1+i], err)
				}
			})
		}
		writers.Wait()
		t.Logf("the 10,000 took %s", time.Since(began).Round(time.Millisecond))
		return errors.Join(append(errs, world.push(again))...)
	})
	world.wrote(burst)
	world.wrote(again)
	for i := range testGoAppBurstWriterCount {
		world.pathTexts[fmt.Sprintf("notes/single/%d", i)] = "last"
	}
	t.Logf("all writes took %s", time.Since(began).Round(time.Millisecond))
	world.awaitHeld()
	t.Logf("the Go app held every file's last content after %s", time.Since(began).Round(time.Millisecond))
	if log := world.logText(); strings.HasSuffix(log[:strings.LastIndex(log, "\n")], "listed again 0 times") {
		t.Errorf("more changed than one answer names, and nothing told it to list the folder again: %s", log)
	}
	world.served(map[string]string{"notes/03/0003": "after them all"}, `written notes/03/0003 "after them all"`)
	world.stop()
}

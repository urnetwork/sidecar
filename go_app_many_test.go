//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// An engine that breaks down under a program that ends with exitCode.
type goAppTestBreakingEngine struct {
	GoAppEngine
	exitCode int
	err      error
}

func (self *goAppTestBreakingEngine) RunGoApp(ctx context.Context, run *GoAppEngineRun) (*GoAppEnd, error) {
	end, err := self.GoAppEngine.RunGoApp(ctx, run)
	if err == nil && end.ExitCode == self.exitCode {
		return nil, self.err
	}
	return end, err
}

// One of many Go apps on a device.
type goAppTestOne struct {
	key  string
	name string
	// the name of the network that it answers at
	address string
	// closed to have its main return, or its engine break down
	leave chan struct{}
	// a visitor's end who comes first and stays
	staying net.Conn
}

// How many goroutines work for the runs of Go apps, their pipes included.
func goAppTestGoroutineCount() int {
	stacks := make([]byte, 4*1024*1024)
	for {
		byteCount := runtime.Stack(stacks, true)
		if byteCount < len(stacks) {
			stacks = stacks[:byteCount]
			break
		}
		stacks = make([]byte, 2*len(stacks))
	}
	count := 0
	for _, stack := range bytes.Split(stacks, []byte("\n\n")) {
		if slices.ContainsFunc([]string{"sidecar.(*goAppRun).", "sidecar.(*GoApps).runFile(", "protocol/wire."}, func(function string) bool {
			return bytes.Contains(stack, []byte(function))
		}) {
			count += 1
		}
	}
	return count
}

// WASM-16 (CO-200, DESIGN-COMPUTE.md §58.5): fifty Go apps run at once on a device, each with a name and a sidecar of its
// own, and end one after the other in the five ways that a Go app ends. Each time its sidecar has left the network, its
// name answers nobody, its visitor's stream and its watch are over, and those that still run answer as before. In the end
// no goroutine of any is left. What a real engine leaves is goappengine's TestFiftyFilesEndAndLeaveNothing, and that api
// doesn't list a client whose sidecar left is cli's TestDaemonGoAppSignsForItselfInTheNetwork.
func TestGoAppsFiftyAtOnceLeaveNothing(t *testing.T) {
	const appCount, breaksDown = 50, 99
	world := newGoAppTestWorld(t)
	host := world.host()
	host.Engine = &goAppTestBreakingEngine{GoAppEngine: host.Engine, exitCode: breaksDown, err: errors.New("the engine broke down")}
	device := world.addDevice("desktop", host)
	connector := &device.network.connector
	listener := func(app *goAppTestOne) *goAppTestListener {
		connector.stateLock.Lock()
		defer connector.stateLock.Unlock()
		return connector.nameServed[app.address]
	}
	// closed once the test needs no program any more: the loops without an end notice nothing before
	allOver := make(chan struct{})
	awaitLeave := func(app *goAppTestOne, program *goAppTestProgram) { <-app.leave }
	awaitEnd := func(app *goAppTestOne, program *goAppTestProgram) { <-program.ctx.Done() }
	stop := func(app *goAppTestOne) error { return device.apps.Stop(t.Context(), app.key, nil) }
	leave := func(app *goAppTestOne) error {
		close(app.leave)
		return nil
	}
	ways := []*struct {
		name     string
		wait     func(app *goAppTestOne, program *goAppTestProgram)
		exitCode int
		end      func(app *goAppTestOne) error
		state    string
	}{
		{name: "main returns", wait: awaitLeave, end: leave, state: GoAppStateFinished},
		{name: "the person stops it", wait: awaitEnd, end: stop, state: GoAppStateStopped},
		{name: "a loop without an end is stopped", wait: func(app *goAppTestOne, program *goAppTestProgram) { <-allOver }, end: stop, state: GoAppStateStopped},
		{name: "a permission is taken back", wait: awaitEnd, state: GoAppStateStopped, end: func(app *goAppTestOne) error {
			page, err := device.apps.Page(t.Context(), app.key)
			if err != nil {
				return err
			}
			for _, permission := range page.Permissions {
				if permission.Thing == app.address {
					return device.apps.Withdraw(t.Context(), app.key, permission.Key)
				}
			}
			return fmt.Errorf("it may do %+v", page.Permissions)
		}},
		{name: "the engine breaks down", wait: awaitLeave, exitCode: breaksDown, end: leave, state: GoAppStateFailed},
	}
	// comes to a Go app and hears its name; the end is the visitor's to close
	visit := func(app *goAppTestOne) (net.Conn, error) {
		theirs, ours := net.Pipe()
		served := listener(app)
		select {
		case served.visitors <- &goAppTestConn{Conn: theirs, app: &SocketGoApp{Name: "planner", Sha256: strings.Repeat("ab", 32)}}:
		case <-served.closed:
			return nil, net.ErrClosed
		}
		heard := make([]byte, len(app.name))
		if _, err := io.ReadFull(ours, heard); err != nil || string(heard) != app.name {
			return nil, fmt.Errorf("it said %q, %v", heard, err)
		}
		return ours, nil
	}

	goroutineCount := goAppTestGoroutineCount()
	apps := []*goAppTestOne{}
	for i := range appCount {
		way, name := ways[i%len(ways)], fmt.Sprintf("app-%02d", i)
		app := &goAppTestOne{key: GoAppKey(world.repoId, name), name: name, address: fmt.Sprintf("tcp/%d/%s", 5000+i, name), leave: make(chan struct{})}
		apps = append(apps, app)
		world.key = app.key
		device.build(goAppTestSource+"// "+name+"\n", func(program *goAppTestProgram) int {
			program.call("evs.write", map[string]any{"path": "notes/a"}, name).want(t, "writing", 0)
			program.watch(map[string]any{"folder": "notes"})
			answer := program.call("net.listen", map[string]any{"address": app.address}, "")
			answer.want(t, "listening", 0)
			if answer.stream == nil {
				return 1
			}
			go func() {
				for visitor := answer.accept(t); visitor != nil; visitor = answer.accept(t) {
					go func() {
						io.WriteString(visitor, name)
						io.Copy(io.Discard, visitor)
						visitor.Close()
					}()
				}
			}()
			way.wait(app, program)
			return way.exitCode
		})
		device.run()
		device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
		device.answer(app.address, &GoAppAnswer{Access: GoAppAccessAllow})
		world.await(name+"'s name", func() bool { return listener(app) != nil })
		var err error
		if app.staying, err = visit(app); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	members := device.network.joinedMembers()
	if len(members) != appCount || world.storage.followerCount() != appCount {
		t.Fatalf("%d sidecars joined and %d folders are followed", len(members), world.storage.followerCount())
	}
	if goAppTestGoroutineCount() < goroutineCount+appCount {
		t.Fatal("the goroutines of the runs aren't found")
	}
	sidecarIds := map[Id]bool{}
	for i, member := range members {
		sidecarIds[member.id] = true
		if signerId := world.storage.newestSigner(apps[i].name + "/notes/a"); member.args.appKey != apps[i].key || signerId != member.id {
			t.Errorf("%s joined as %s of %s, and %s signed its file", apps[i].name, member.id, member.args.appKey, signerId)
		}
	}
	if len(sidecarIds) != appCount || sidecarIds[device.id] {
		t.Errorf("the Go apps are %d sidecars, the device's among them: %v", len(sidecarIds), sidecarIds[device.id])
	}

	for i, app := range apps {
		way := ways[i%len(ways)]
		world.key = app.key
		if err := way.end(app); err != nil {
			t.Fatalf("%s, %s: %v", app.name, way.name, err)
		}
		device.awaitState(way.state)
		if closed, _ := members[i].over(); !closed {
			t.Errorf("%s, %s: its sidecar is still in the network", app.name, way.name)
		}
		if _, err := visit(app); !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s, %s: its name still answers, %v", app.name, way.name, err)
		}
		if _, err := app.staying.Read(make([]byte, 1)); err == nil {
			t.Errorf("%s, %s: its visitor still hears something", app.name, way.name)
		}
		if count := world.storage.followerCount(); count != appCount-1-i {
			t.Errorf("%s, %s: %d folders are followed", app.name, way.name, count)
		}
		for j := i + 1; j < appCount; j += 1 {
			visitor, err := visit(apps[j])
			if err != nil {
				t.Fatalf("%s, %s: %s notices, %v", app.name, way.name, apps[j].name, err)
			}
			visitor.Close()
			if closed, _ := members[j].over(); closed {
				t.Errorf("%s, %s: the sidecar of %s left", app.name, way.name, apps[j].name)
			}
		}
	}
	if joined := len(device.network.joinedMembers()); joined != appCount {
		t.Errorf("%d sidecars joined", joined)
	}
	close(allOver)
	testAwaitDone(t, "the goroutines of the Go apps to end", func() bool { return goAppTestGoroutineCount() <= goroutineCount })
}

// WASM-15: ten thousand writes at once, all in one push and in many while the Go app reads, leave it with every file's
// last content. It does what a program has to: it reads each file that it is told of, and the folder where it is told to
// list again.
func TestGoAppKeepsTheLastOfTenThousandWrites(t *testing.T) {
	const writeCount, fileCount = 10_000, 3_000
	for _, pushCount := range []int{1, 100} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		kept := make(chan map[string]string, 1)
		sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
			pathContents := map[string]string{}
			read := func(path string) {
				answer := program.call("evs.read", map[string]any{"path": "notes/" + path}, "")
				if answer.code == GoAppCodeNotFound {
					delete(pathContents, path)
					return
				}
				answer.want(t, "reading "+path, 0)
				pathContents[path] = answer.content
			}
			watch := program.watch(map[string]any{"folder": "notes"})
			for pathContents["last"] == "" {
				events := watch.next()
				if events == nil {
					return 1
				}
				for _, event := range events {
					switch event.Op {
					case wire.WatchRescan:
						clear(pathContents)
						listing := program.call("evs.list", map[string]any{"path": "notes"}, "")
						listing.want(t, "listing", 0)
						entries, _ := listing.head["entries"].([]any)
						for _, entry := range entries {
							name, _ := entry.(map[string]any)["name"].(string)
							read(name)
						}
					case wire.WatchRemoved:
						delete(pathContents, event.Path)
					default:
						read(event.Path)
					}
				}
			}
			kept <- pathContents
			return 0
		})
		device.runWithLeave(sha256)
		world.awaitFollowers(1)

		last := map[string]string{}
		push := []*goAppTestVersion{}
		put := func(path string, content string, removed bool) {
			push = append(push, &goAppTestVersion{path: "notes-api/notes/" + path, content: content, removed: removed, signerId: device.id, provenance: &EvsPushProvenance{}})
			last[path] = content
			if removed {
				delete(last, path)
			}
		}
		for i := range writeCount {
			// each file several times, far apart, and some of them gone for good or for a while
			path := strconv.Itoa(i * 7 % fileCount)
			put(path, fmt.Sprintf("write %d", i), last[path] != "" && i%11 == 0)
			if len(push) == writeCount/pushCount {
				world.storage.putAll(push...)
				push = nil
			}
		}
		put("last", "done", false)
		world.storage.putAll(push...)
		device.awaitState(GoAppStateFinished)
		if got := <-kept; !maps.Equal(got, last) {
			t.Errorf("after %d pushes it has %d files, want %d with the last content of each", pushCount, len(got), len(last))
		}
	}
}

var _ GoAppEngine = (*goAppTestBreakingEngine)(nil)

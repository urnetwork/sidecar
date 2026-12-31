//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// What call answers, while the clock and the other devices go on.
func goAppTestAnswerOf[T any](world *goAppTestWorld, what string, call func() (T, error)) (T, error) {
	world.t.Helper()
	type ended struct {
		answer T
		err    error
	}
	done := make(chan *ended, 1)
	go func() {
		answer, err := call()
		done <- &ended{answer: answer, err: err}
	}()
	var end *ended
	world.await(what, func() bool {
		select {
		case end = <-done:
			return true
		default:
			return false
		}
	})
	return end.answer, end.err
}

// The person's yes on this device to run the last file on another.
func (self *goAppTestDevice) runOn(other *goAppTestDevice, keys ...string) error {
	t := self.world.t
	t.Helper()
	places, err := self.apps.Places(t.Context(), self.world.key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = goAppTestAnswerOf(self.world, other.name+" to run it", func() (struct{}, error) {
		return struct{}{}, self.apps.RunOn(t.Context(), self.world.key, other.id, places.Digest, keys, nil)
	})
	return err
}

func (self *goAppTestDevice) logOf(other *goAppTestDevice, search string, beforeSeq uint64, limit int) (*GoAppLogPage, error) {
	self.world.t.Helper()
	return goAppTestAnswerOf(self.world, "the log on "+other.name, func() (*GoAppLogPage, error) {
		return self.apps.LogPage(self.world.t.Context(), &GoAppLogArgs{Key: self.world.key, DeviceId: &other.id, Search: search, BeforeSeq: beforeSeq, Limit: limit})
	})
}

func goAppTestTexts(page *GoAppLogPage) []string {
	texts := []string{}
	for _, line := range page.Lines {
		if !line.App {
			texts = append(texts, line.Text)
		}
	}
	return texts
}

// The files about logs in the vault.
func (self *goAppTestStore) logPaths(directory string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := []string{}
	for path := range self.pathFiles {
		if strings.HasPrefix(path, directory+"/") {
			paths = append(paths, path)
		}
	}
	return paths
}

// The person reads on the phone what a Go app prints on the nas: the newest lines, those with some words, the ones
// before, and what comes while they look. Once nobody looks, nothing of it stays in the vault. A nas that is off has left
// the end of the log behind.
func TestGoAppLogIsReadFromAnotherDevice(t *testing.T) {
	world := newGoAppTestWorld(t)
	phone, nas := world.addDevice("phone", world.host()), world.addDevice("nas", world.host())
	prints := make(chan string, 8)
	phone.build(goAppTestSource, func(program *goAppTestProgram) int {
		for i := range 5 {
			program.run.Output(false, fmt.Appendf(nil, "line %d\n", i+1), 0)
		}
		for {
			select {
			case text := <-prints:
				program.run.Output(false, []byte(text+"\n"), 0)
			case <-program.ctx.Done():
				return 0
			}
		}
	})
	if _, err := phone.logOf(nas, "", 0, 10); err != nil {
		t.Fatalf("a log without a line: %v", err)
	}
	if err := phone.runOn(nas); err != nil {
		t.Fatal(err)
	}
	nas.awaitState(GoAppStateRunning)
	world.await("the lines on the phone", func() bool {
		page, err := phone.logOf(nas, "", 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		return page.AsOfMillis == 0 && slices.Equal(goAppTestTexts(page), []string{"line 1", "line 2", "line 3", "line 4", "line 5"})
	})
	found, err := phone.logOf(nas, "LINE 3", 0, 100)
	if err != nil || !slices.Equal(goAppTestTexts(found), []string{"line 3"}) {
		t.Fatalf("the search finds %+v, %v", found, err)
	}
	before, err := phone.logOf(nas, "", found.Lines[0].Seq, 1)
	if err != nil || !slices.Equal(goAppTestTexts(before), []string{"line 2"}) || !before.More {
		t.Fatalf("before it is %+v, %v", before, err)
	}
	if lines, _, err := phone.apps.Log(t.Context(), world.key, nil, "", 0, 100); err != nil || len(lines) != 0 {
		t.Fatalf("the phone's own log has %d lines, %v", len(lines), err)
	}

	prints <- "news"
	world.await("the news", func() bool {
		page, err := phone.logOf(nas, "", 0, 100)
		return err == nil && slices.Contains(goAppTestTexts(page), "news")
	})
	if asks := world.store.logPaths(goAppVaultLogAskDirectory); len(asks) == 0 {
		t.Fatal("nothing was asked")
	}
	world.await("the questions to end", func() bool {
		return len(world.store.logPaths(goAppVaultLogAskDirectory)) == 0 && len(world.store.logPaths(goAppVaultLogAnswerDirectory)) == 0
	})

	if err := phone.apps.Stop(t.Context(), world.key, &nas.id); err != nil {
		t.Fatal(err)
	}
	nas.awaitState(GoAppStateStopped)
	world.await("the end of the log", func() bool { return len(world.store.logPaths(goAppVaultLogEndDirectory)) == 1 })
	nas.off.Store(true)
	nas.close()
	left, err := phone.logOf(nas, "", 0, 100)
	if err != nil || left.AsOfMillis == 0 || !slices.Contains(goAppTestTexts(left), "news") {
		t.Fatalf("of a device that is off the log is %+v, %v", left, err)
	}
	// off, and so it answers no question that it finds in the vault either
	laptop := world.addDevice("laptop", world.host())
	laptop.off.Store(true)
	laptop.close()
	if _, err := phone.logOf(laptop, "", 0, 100); !errors.Is(err, ErrGoAppLogAway) {
		t.Fatalf("of a device that is off and ran nothing: %v", err)
	}
}

// Somebody who comes back to a log gets it as it is now, and not what the vault still has of the last look.
func TestGoAppLogAnswerIsToThisLook(t *testing.T) {
	world := newGoAppTestWorld(t)
	phone, nas := world.addDevice("phone", world.host()), world.addDevice("nas", world.host())
	prints := make(chan string)
	nas.build(goAppTestSource, func(program *goAppTestProgram) int {
		for {
			select {
			case text := <-prints:
				program.run.Output(false, []byte(text+"\n"), 0)
			case <-program.ctx.Done():
				return 0
			}
		}
	})
	nas.run()
	nas.awaitState(GoAppStateRunning)
	prints <- "one"
	world.await("the first line", func() bool {
		page, err := phone.logOf(nas, "", 0, 10)
		return err == nil && slices.Contains(goAppTestTexts(page), "one")
	})
	// the phone's app starts again
	phone.close()
	again := world.addDeviceOn("phone", phone.id, phone.local, phone.runs, world.host())
	prints <- "two"
	page, err := again.logOf(nas, "", 0, 10)
	if err != nil || page.AsOfMillis != 0 || !slices.Equal(goAppTestTexts(page), []string{"one", "two"}) {
		t.Fatalf("after a new start the log is %+v, %v", page, err)
	}
}

// A page in a browser starts a file that never ran on the person's nas. The yes there is the one to the file too, keeps
// what they tick, and takes their presence key; without it nothing is written.
func TestGoAppStartsOnAnotherDeviceFromAPage(t *testing.T) {
	world := newGoAppTestWorld(t)
	pageHost := world.host()
	pageHost.InPage, pageHost.EndsWithApp = true, true
	page, nas := world.addDevice("page", pageHost), world.addDevice("nas", world.host())
	saves, answer := []HarnessSave{}, errors.New("no key")
	page.confirm = func(saving *harnessSaving) error {
		saves = append(saves, saving.save)
		if !strings.Contains(string(saving.content), nas.id.String()) || len(saving.facts) == 0 {
			t.Errorf("the person confirms %q with %d facts", saving.content, len(saving.facts))
		}
		return answer
	}
	page.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one")
		<-program.ctx.Done()
		return 0
	})
	places, err := page.apps.Places(t.Context(), world.key)
	if err != nil || places.Review == nil || places.Review.Seen || len(places.Names) != 0 || len(places.Places) != 1 {
		t.Fatalf("a file that never ran could run on %+v, %v", places, err)
	}
	if err := page.runOn(nas, "a permission of no file"); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Fatalf("keeping what isn't there: %v", err)
	}
	if err := page.runOn(nas); !errors.Is(err, answer) || !slices.Equal(saves, []HarnessSave{HarnessSaveGoAppRunOn}) {
		t.Fatalf("without the key: %v, %v", err, saves)
	}
	if record, err := page.apps.record(t.Context(), world.key); err != nil || len(record.Keep) != 0 || record.Ran != nil {
		t.Fatalf("without the key the record is %+v, %v", record, err)
	}
	answer = nil
	if err := page.runOn(nas); err != nil {
		t.Fatal(err)
	}
	if len(saves) != 2 {
		t.Errorf("one yes asked for the key %d times", len(saves)-1)
	}
	// it asks there, and the page answers
	page.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	world.await("the note", func() bool {
		content, _ := world.storage.newest("notes-api/notes/a")
		return content == "one"
	})
	if view := page.view(); view != nil && view.State == GoAppStateRunning {
		t.Errorf("it runs in the page too")
	}
	if places, err = page.apps.Places(t.Context(), world.key); err != nil || places.Review != nil || !places.Places[0].Running {
		t.Fatalf("afterwards it could run on %+v, %v", places, err)
	}
	if err := page.apps.Stop(t.Context(), world.key, &nas.id); err != nil {
		t.Fatal(err)
	}
	nas.awaitState(GoAppStateStopped)
}

// A Go app that prints without a pause doesn't fill the vault: the answers to somebody who looks come further apart.
func TestGoAppLogAnswersSlowDown(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	answering := &goAppLogAnswering{}
	if wait := answering.waits(now); wait != 0 {
		t.Fatalf("the first answer waits %v", wait)
	}
	answering.answeredAt, answering.busySince = now, now
	if wait := answering.waits(now.Add(time.Second)); wait != goAppLogAnswerInterval-time.Second {
		t.Errorf("the second answer waits %v", wait)
	}
	answering.answeredAt = now.Add(goAppLogAnswerSlowAfter)
	if wait := answering.waits(answering.answeredAt); wait != goAppLogAnswerSlowInterval {
		t.Errorf("after a long while an answer waits %v", wait)
	}
	lines := []*GoAppLogLine{{Seq: 1, Text: strings.Repeat("a", 300)}, {Seq: 2, Text: strings.Repeat("b", 300)}, {Seq: 3, Text: strings.Repeat("c", 900)}}
	if newest, cut := newestGoAppLogLines(lines, 500); !cut || len(newest) != 1 || newest[0].Seq != 3 {
		t.Errorf("what fits is %d lines, cut %t", len(newest), cut)
	}
	if all, cut := newestGoAppLogLines(lines, 5000); cut || len(all) != 3 {
		t.Errorf("all that fits is %d lines, cut %t", len(all), cut)
	}
}

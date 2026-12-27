//go:build linux

// What must not get a task: a closed session, another version, another program, and the harness under the list of the release.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A copy of the harness at program, with version in the place of its own wherever it names it, unless version is empty. The copy
// is made in the container, runs there alone and goes with it.
func (self *check) copyOfHarness(program string, version string) error {
	content, err := os.ReadFile(self.request.Harness)
	if err != nil {
		return err
	}
	if version != "" {
		if len(version) != len(self.request.Target.Version) {
			return errors.New("the other version has another length")
		}
		content = bytes.ReplaceAll(content, []byte(self.request.Target.Version), []byte(version))
	}
	if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
		return err
	}
	return os.WriteFile(program, content, 0o700)
}

// Opens a session of program and lets it do a turn. The phone must be offered nothing, for much longer than an offer takes.
func (self *check) neverOffered(ctx context.Context, program string) error {
	opened, err := self.computer.openHarness(ctx, self.request.Target.Binary, program, self.model, self.garden, false)
	if err != nil {
		return err
	}
	defer opened.close()
	before := len(self.model.all())
	if err := opened.say(otherMessage); err != nil {
		return err
	}
	if err := until(ctx, waitTimeout, "turn at the pretend model", func() (bool, error) { return before < len(self.model.all()), nil }); err != nil {
		return fmt.Errorf("%w; the harness shows %s", err, tail(opened.window.unread(), 1500))
	}
	for end := time.Now().Add(max(15*time.Second, 3*self.offered)); time.Now().Before(end); time.Sleep(time.Second) {
		if offered, shown := self.isOffered(ctx); offered {
			return fmt.Errorf("the phone is offered it: %s", tail(shown, 800))
		}
	}
	return ctx.Err()
}

func (self *check) refusals(ctx context.Context) error {
	binary, version := self.request.Target.Binary, self.request.Target.Version
	if err := until(ctx, waitTimeout, "end of the closed session's offer", func() (bool, error) {
		offered, _ := self.isOffered(ctx)
		return !offered, nil
	}); err != nil {
		return err
	}
	if shown, err := self.phone.run(ctx, nil, "run", "--model="+harnessModels[binary], "Count the beds again."); err == nil {
		return fmt.Errorf("the phone sends a task to a closed session: %s", tail(shown, 800))
	}
	self.saw("refused, closed session: the phone no longer lists it, and sends no task to it")

	// a version of another major: an unlisted one of the same major inherits a passed row, as the design says
	other := map[string]string{"claude": "3", "codex": "1"}[binary] + version[strings.Index(version, "."):]
	changed := filepath.Join(self.computer.home, "changed", binary)
	if err := self.copyOfHarness(changed, other); err != nil {
		return err
	}
	if digest, err := digestOf(changed); err != nil || digest == self.request.Image {
		return errors.New("the changed copy has the pinned digest")
	}
	if said, err := harnessVersion(ctx, changed, self.computer.home); err != nil || said != versionLine(self.request.Target, other) {
		return fmt.Errorf("the changed copy says of itself %q (%v)", said, err)
	}
	if err := self.neverOffered(ctx, changed); err != nil {
		return fmt.Errorf("version %s: %w", other, err)
	}
	self.saw("refused, wrong version: a copy that calls itself %s opened a session and did a turn, and the phone was offered nothing", other)

	renamed := filepath.Join(self.computer.home, "renamed", "other-program")
	if err := self.copyOfHarness(renamed, ""); err != nil {
		return err
	}
	if err := self.neverOffered(ctx, renamed); err != nil {
		return fmt.Errorf("another program: %w", err)
	}
	self.saw("refused, wrong executable: the same harness under another program's name did a turn, and the phone was offered nothing")

	self.computer.stop()
	if err := self.computer.install(self.config.UrReleased); err != nil {
		return err
	}
	if err := self.computer.start(ctx); err != nil {
		return err
	}
	if err := self.computer.awaitOnline(ctx); err != nil {
		return err
	}
	if err := self.neverOffered(ctx, self.request.Harness); err != nil {
		return fmt.Errorf("the released list: %w", err)
	}
	self.saw("refused, the commit's own list: with ur as the commit has it, every row open, the pinned harness did a turn, and the phone was offered nothing")
	return nil
}

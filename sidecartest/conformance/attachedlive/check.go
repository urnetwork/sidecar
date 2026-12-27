//go:build linux

// The check itself (ATTACHED.md): one person, a second computer of theirs that stands for the phone, and the computer on which the
// pinned harness is open. A task goes from the first to the second, into that very session, and its result comes back.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// What TestAttachedLivePath hands over on standard input, and wants back on standard output.
type checkTarget struct {
	Binary  string `json:"binary"`
	Version string `json:"version"`
	Path    string `json:"path"`
}

type checkRequest struct {
	Target  checkTarget `json:"target"`
	Harness string      `json:"harness"`
	Image   string      `json:"image"`
	Marker  string      `json:"marker"`
}

type checkObservation struct {
	Event     string `json:"event"`
	Session   string `json:"session"`
	Operation string `json:"operation,omitempty"`
	Marker    string `json:"marker,omitempty"`
}

type checkTranscript struct {
	Target       checkTarget         `json:"target"`
	Image        string              `json:"image"`
	Observations []*checkObservation `json:"observations"`
}

// Beside this program, since the test gives it an empty environment.
type checkConfig struct {
	// ur with the one row as passed, and ur with every row open, as the commit has them
	Ur     string `json:"ur"`
	UrOpen string `json:"ur_open"`
	World  string `json:"world"`
	Unlock string `json:"unlock"`
	Report string `json:"report"`
}

const (
	firstMessage = "Keep the garden's list in order."
	otherMessage = "Name the beds of the garden."
)

type check struct {
	request *checkRequest
	config  *checkConfig
	begun   time.Time
	report  *os.File
	// how long the offer took where it works: a refusal is watched for longer
	offered time.Duration

	model    *pretendModel
	person   *person
	phone    *computer
	computer *computer
	garden   string
	other    string
	// the pretend model's first answer waits for it, as a turn that works
	release chan struct{}
	result  string
}

// One line of the evidence.
func (self *check) saw(format string, args ...any) {
	fmt.Fprintf(self.report, "- %3.0f s: %s\n", time.Since(self.begun).Seconds(), fmt.Sprintf(format, args...))
}

func digestOf(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func harnessVersion(ctx context.Context, program string, home string) (string, error) {
	command := exec.CommandContext(ctx, program, "--version")
	command.Env = []string{"HOME=" + home, "TMPDIR=" + home, "PATH=/usr/bin:/bin"}
	said, err := command.Output()
	return strings.TrimSpace(string(said)), err
}

// What a harness of this version says of itself.
func versionLine(target checkTarget, version string) string {
	if target.Binary == "claude" {
		return version + " (Claude Code)"
	}
	return "codex-cli " + version
}

func lastHolds(turn *modelTurn, text string) bool {
	return strings.Contains(strings.Join(turn.Last, "\n"), text)
}

func (self *check) says(turn *modelTurn) *modelSays {
	if lastHolds(turn, self.request.Marker) {
		return &modelSays{Text: self.result}
	}
	if lastHolds(turn, firstMessage) {
		<-self.release
	}
	return &modelSays{Text: "The list is in order."}
}

// How often text came as something new to a model, and how often it stands in the conversation that was sent last.
func arrivals(turns []*modelTurn, text string) (news int, inLast int) {
	for _, turn := range turns {
		if lastHolds(turn, text) {
			news++
		}
	}
	if len(turns) != 0 {
		inLast = strings.Count(strings.Join(turns[len(turns)-1].Texts, "\n"), text)
	}
	return news, inLast
}

// Waits until is holds.
func until(ctx context.Context, limit time.Duration, what string, is func() (bool, error)) error {
	for end := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		ok, err := is()
		if err != nil || ok {
			return err
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			return errors.New("no " + what)
		}
	}
}

// Whether the phone sees a session that takes a task on the harness's model.
func (self *check) isOffered(ctx context.Context) (bool, string) {
	shown, err := self.phone.run(ctx, nil, "models", "--harness")
	return err == nil && strings.Contains(shown, harnessModels[self.request.Target.Binary]), shown
}

func (self *check) run(ctx context.Context, home string) (*checkTranscript, error) {
	target := self.request.Target
	if target.Path != "hook" || harnessModels[target.Binary] == "" {
		return nil, errors.New("this controller knows the hook of claude and of codex alone")
	}
	image, err := digestOf(self.request.Harness)
	if err != nil || image != self.request.Image {
		return nil, fmt.Errorf("the harness's digest is %s (%v)", image, err)
	}
	if said, err := harnessVersion(ctx, self.request.Harness, home); err != nil || said != versionLine(target, target.Version) {
		return nil, fmt.Errorf("the harness says of itself %q (%v)", said, err)
	}
	self.saw("the harness is the pinned one: it says %q, sha256 %s", versionLine(target, target.Version), image)

	at := &world{}
	encoded, err := os.ReadFile(self.config.World)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(encoded, at); err != nil {
		return nil, err
	}
	if self.person, err = newPerson(at); err != nil {
		return nil, err
	}
	if self.model, err = newPretendModel("127.0.0.1:0", nil, self.says); err != nil {
		return nil, err
	}
	defer self.model.close()
	if err := self.person.signUp(ctx); err != nil {
		return nil, fmt.Errorf("the sign-up: %w", err)
	}

	if self.phone, err = newComputer("phone", home, self.config.Ur, at.CaFile, self.config.Unlock, true); err != nil {
		return nil, err
	}
	defer self.phone.close()
	if err := self.phone.join(ctx, self.person); err != nil {
		return nil, err
	}
	if err := self.phone.awaitOnline(ctx); err != nil {
		return nil, err
	}
	if self.computer, err = newComputer("computer", home, self.config.Ur, at.CaFile, self.config.Unlock, false); err != nil {
		return nil, err
	}
	defer self.computer.close()
	if err := self.computer.join(ctx, self.person); err != nil {
		return nil, err
	}
	if err := self.phone.letIn(ctx, self.computer); err != nil {
		return nil, err
	}
	self.saw("a made-up person has two computers in one network: the phone's stand-in, and the one with the harness")

	self.garden, self.other = filepath.Join(self.computer.home, "garden"), filepath.Join(self.computer.home, "other")
	for _, folder := range []string{self.garden, self.other} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			return nil, err
		}
	}
	if err := self.computer.prepareHarness(target.Binary, self.model, []string{self.garden, self.other}); err != nil {
		return nil, err
	}
	if shown, err := self.computer.run(ctx, []typed{{question: "[y/N] ", answer: "y"}}, "install", target.Binary); err != nil || !strings.Contains(shown, "installed in "+target.Binary) {
		return nil, fmt.Errorf("ur install %s: %v: %s", target.Binary, err, tail(shown, 1200))
	}

	observations, err := self.deliver(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.refusals(ctx); err != nil {
		return nil, err
	}
	return &checkTranscript{Target: target, Image: image, Observations: observations}, nil
}

// The task into the open session, and its result back.
func (self *check) deliver(ctx context.Context) ([]*checkObservation, error) {
	binary, marker := self.request.Target.Binary, self.request.Marker
	opened, err := self.computer.openHarness(ctx, binary, self.request.Harness, self.model, self.garden, true)
	if err != nil {
		return nil, err
	}
	defer opened.close()
	if err := opened.say(firstMessage); err != nil {
		return nil, err
	}
	if err := self.awaitTurn(ctx, opened, firstMessage, ""); err != nil {
		return nil, err
	}
	self.saw("ready: session %s of the harness is open, the person's own message is with its model, and the model works on it", opened.session)
	running, err := self.runningImages(self.request.Image)
	if err != nil {
		return nil, err
	}
	self.saw("the pinned program is what runs: %d of its processes, each with that sha256", running)

	asked, shown := time.Now(), ""
	if err := until(ctx, waitTimeout, "offer of the session on the phone", func() (offered bool, err error) {
		offered, shown = self.isOffered(ctx)
		return offered, nil
	}); err != nil {
		return nil, fmt.Errorf("%w: %s; the harness shows %s", err, tail(shown, 800), tail(opened.window.unread(), 1500))
	}
	self.offered = time.Since(asked)
	self.saw("the phone lists that session's model for a task")

	sent, err := startTerminal(self.phone.home, self.phone.environment, self.phone.ur, "run", "--model="+harnessModels[binary], "Count the beds of the garden. The slip says "+marker+".")
	if err != nil {
		return nil, err
	}
	defer sent.close()
	// who can read the task, then the task itself
	for _, question := range []string{"or anything else for Not now: ", "[y/N] "} {
		if _, _, err := sent.await(ctx, question); err != nil {
			return nil, err
		}
		if err := sent.enter("y\n"); err != nil {
			return nil, err
		}
	}
	for _, text := range []string{"\nrun ", "  queued  "} {
		if _, _, err := sent.await(ctx, text); err != nil {
			return nil, err
		}
	}
	self.saw("the person sent the task from the phone and said yes to it; it is in line, since the session is in a turn")

	if err := self.strangers(ctx, opened); err != nil {
		return nil, err
	}
	if news, _ := arrivals(self.model.all(), marker); news != 0 {
		return nil, errors.New("the task arrived before the turn ended")
	}

	close(self.release)
	if err := until(ctx, waitTimeout, "arrival of the task in the session", func() (bool, error) {
		news, _ := arrivals(self.model.of(opened.session), marker)
		return 0 < news, nil
	}); err != nil {
		return nil, fmt.Errorf("%w; the harness shows %s", err, tail(opened.window.unread(), 1500))
	}
	received, lines := time.Now(), []string{}
	if err := until(ctx, 20*time.Second, "word of the Stop hook in the harness's own record", func() (found bool, err error) {
		lines, err = self.computer.recordLines(binary, opened.session, marker)
		for _, line := range lines {
			found = found || isStopHookLine(binary, line)
		}
		return found, err
	}); err != nil {
		return nil, fmt.Errorf("%w: %.3000s", err, strings.Join(lines, "\n"))
	}
	self.saw("submitted: the harness's own record of that session has the task as the answer of its Stop hook, with the marker %s", marker)
	self.saw("received: the session's next request to its model carries the marker, as what the model has to do now")

	if _, _, err := sent.await(ctx, self.result); err != nil {
		return nil, fmt.Errorf("the result: %w", err)
	}
	if err := sent.awaitEnd(ctx); err != nil {
		return nil, fmt.Errorf("the phone's command: %w", err)
	}
	self.saw("the phone shows the model's answer %s, %.0f s after the task arrived, and its command ended well", self.result, time.Since(received).Seconds())

	// a second delivery would come at the end of a turn
	for i := range 3 {
		if i == 2 {
			self.computer.stop()
			if err := self.computer.start(ctx); err != nil {
				return nil, err
			}
			if err := self.computer.awaitOnline(ctx); err != nil {
				return nil, err
			}
		}
		if err := opened.window.awaitQuiet(ctx, 2*time.Second); err != nil {
			return nil, err
		}
		before := len(self.model.of(opened.session))
		if err := opened.say(otherMessage); err != nil {
			return nil, err
		}
		if err := until(ctx, waitTimeout, "further turn", func() (bool, error) { return before < len(self.model.of(opened.session)), nil }); err != nil {
			return nil, fmt.Errorf("%w; the harness shows %s", err, tail(opened.window.unread(), 1500))
		}
		time.Sleep(4 * time.Second)
	}
	news, inLast := arrivals(self.model.of(opened.session), marker)
	everywhere, _ := arrivals(self.model.all(), marker)
	if news != 1 || inLast != 1 || everywhere != 1 {
		return nil, fmt.Errorf("after further turns the marker had arrived %d times, %d times in any session, and stands %d times in the conversation", news, everywhere, inLast)
	}
	self.saw("no second delivery: three more turns ended, the last after ur's daemon had started anew, and the marker arrived once, in one session")
	return []*checkObservation{
		{Event: "ready", Session: opened.session},
		{Event: "submitted", Session: opened.session, Operation: "Stop", Marker: marker},
		{Event: "received", Session: opened.session, Marker: marker},
	}, nil
}

// How many processes of the harness run on the computer. Each must be the program with this digest: Codex keeps its sessions in a
// process of its own, which it starts from a copy.
func (self *check) runningImages(image string) (int, error) {
	running := 0
	for _, pid := range self.computer.processes() {
		program, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil || filepath.Base(program) != filepath.Base(self.request.Harness) {
			continue
		}
		digest, err := digestOf(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil || digest != image {
			return 0, fmt.Errorf("the harness runs %s with the digest %s (%v)", program, digest, err)
		}
		running++
	}
	if running == 0 {
		return 0, errors.New("no process of the harness runs")
	}
	return running, nil
}

// Waits until text is with the model, and learns there which session the window holds. It is another one than not.
func (self *check) awaitTurn(ctx context.Context, opened *openHarness, text string, not string) error {
	if err := until(ctx, waitTimeout, "turn at the pretend model", func() (bool, error) {
		for _, turn := range self.model.all() {
			if turn.Session != "" && turn.Session != not && lastHolds(turn, text) {
				opened.session = turn.Session
			}
		}
		return opened.session != "", nil
	}); err != nil {
		return fmt.Errorf("%w; the harness shows %s", err, tail(opened.window.unread(), 1500))
	}
	return nil
}

// Whether a line of the harness's own record gives its words as a Stop hook's.
func isStopHookLine(binary string, line string) bool {
	switch binary {
	case "claude":
		return strings.Contains(line, "Stop hook feedback")
	case "codex":
		return strings.Contains(line, "hook_prompt")
	}
	return false
}

// While the task is in line: a hook that no harness ran, and another open session, get nothing of it.
func (self *check) strangers(ctx context.Context, opened *openHarness) error {
	binary := self.request.Target.Binary
	payload, err := json.Marshal(map[string]any{"session_id": opened.session, "transcript_path": filepath.Join(self.computer.home, "none.jsonl"), "cwd": self.garden,
		"hook_event_name": "Stop", "stop_hook_active": false})
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, self.computer.ur, "hook", binary)
	command.Dir, command.Env, command.Stdin = self.garden, self.computer.environment, strings.NewReader(string(payload))
	said, err := command.Output()
	if err != nil || len(said) != 0 {
		return fmt.Errorf("a hook that the harness didn't run was answered (%v): %s", err, tail(string(said), 300))
	}
	self.saw("refused, wrong process: an end of a turn under that session's name, from a program that isn't the harness, got no answer")

	second, err := self.computer.openHarness(ctx, binary, self.request.Harness, self.model, self.other, false)
	if err != nil {
		return err
	}
	defer second.close()
	if err := second.say(otherMessage); err != nil {
		return err
	}
	if err := self.awaitTurn(ctx, second, otherMessage, opened.session); err != nil {
		return err
	}
	time.Sleep(5 * time.Second)
	if news, _ := arrivals(self.model.of(second.session), self.request.Marker); news != 0 {
		return errors.New("another session of the harness got the task")
	}
	self.saw("refused, wrong session: a second session of the same harness, %s, ended a turn and got nothing", second.session)
	return nil
}

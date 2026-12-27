package cli

// The daemon's refresh of the skills ur install wrote (cmd_install_refresh.go): its place on the gateway's refresher,
// before the gateway's step and under the order lock each config check holds; its interval on a fake clock; its
// reasons logged once; and the files and `ur status` lines a switch leaves.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A logger keeping what the refresher says.
type testUrSkillRefreshLog struct {
	sidecar.Logger
	stateLock sync.Mutex
	infos     []string
	warnings  []string
}

func (self *testUrSkillRefreshLog) Info(args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.infos = append(self.infos, fmt.Sprint(args...))
}

func (self *testUrSkillRefreshLog) Warningf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.warnings = append(self.warnings, fmt.Sprintf(format, args...))
}

// How many lines the refresher logged, its infos and its warnings.
func (self *testUrSkillRefreshLog) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.infos), len(self.warnings)
}

const testUrSkillRefreshUrPath = "/opt/ur/bin/ur"

// A skills refresher on clock and log whose refresh is refresh, the person's home home.
func newTestUrSkillRefresher(clock sidecar.Clock, log sidecar.Logger, home string, refresh func(context.Context, *mcp.HarnessSkillRefreshArgs) []*mcp.HarnessSkillRefresh) *urSkillRefresher {
	return newUrSkillRefresher(&urSkillRefresherArgs{
		StateDirectory: filepath.Join(home, "state"),
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
		Settings:       sidecar.DefaultSidecarSettings,
		Home:           func() (string, error) { return home, nil },
		Executable:     func() (string, error) { return testUrSkillRefreshUrPath, nil },
		Clock:          clock,
		Log:            log,
		Refresh:        refresh,
	})
}

// The skills' step runs first at a wake, before the gateway's, and both it and each config check hold the one order
// lock, so no check runs while a skill is being written: inside the step and inside the check, the lock is held.
func TestRefreshOrderLock(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	var refresher *urGatewayRefresher
	order := []string{}
	held := func(when string) {
		if refresher.orderLock.TryLock() {
			refresher.orderLock.Unlock()
			t.Errorf("%s ran outside the order lock", when)
		}
	}
	skills := newTestUrSkillRefresher(clock, sidecar.NewNoopLogger(), home, func(ctx context.Context, args *mcp.HarnessSkillRefreshArgs) []*mcp.HarnessSkillRefresh {
		held("the skills' step")
		order = append(order, "skills")
		return nil
	})
	// a gateway install's seal, so the gateway's step reads its network
	seal, err := json.Marshal(&mcp.HarnessSeal{Version: 1, Harness: "codex", UrPath: testUrSkillRefreshUrPath, OutwardTools: []string{},
		Files: []*mcp.HarnessSealFile{}, Gateway: &mcp.HarnessGateway{NetworkId: sidecar.NewId(), Tiers: map[string]string{}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, "harness"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "harness", "codex.json"), seal, 0o600); err != nil {
		t.Fatal(err)
	}
	refresher = newUrGatewayRefresher(&urGatewayRefresherArgs{
		StateDirectory: state,
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
		Settings:       sidecar.DefaultGatewaySettings(),
		Executable:     func() (string, error) { return testUrSkillRefreshUrPath, nil },
		Network: func(networkId sidecar.Id) (urGatewayModelsSource, bool) {
			order = append(order, "gateway")
			return nil, false
		},
		Skills: skills,
		Clock:  clock,
		Log:    sidecar.NewNoopLogger(),
	})
	check := refresher.check(func(ctx context.Context, harness string, cwd string) (bool, error) {
		held("the config check")
		order = append(order, "check")
		return false, nil
	})

	refresher.refreshAll(context.Background())
	if changed, err := check(context.Background(), "codex", home); changed || err != nil {
		t.Fatalf("the check: %t, %v", changed, err)
	}
	select {
	case <-refresher.wake:
	default:
		t.Error("the check did not wake the refresher")
	}
	if want := []string{"skills", "gateway", "check"}; !slices.Equal(order, want) {
		t.Errorf("the order: %v, want %v", order, want)
	}
}

// On a fake clock: the refresher refreshes the skills at its start and again when a config check wakes it once the
// interval has passed, but not within it; an install ur install is writing is tried again at the next wake; a reason
// is logged once until it changes, as are the skills left; each write is said.
func TestRefreshDaemonWiring(t *testing.T) {
	home := t.TempDir()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	log := &testUrSkillRefreshLog{Logger: sidecar.NewNoopLogger()}
	interval := sidecar.DefaultSkillSettings().InstalledRefreshInterval
	calls := make(chan *mcp.HarnessSkillRefreshArgs, 16)
	var stateLock sync.Mutex
	answer := []*mcp.HarnessSkillRefresh{}
	setAnswer := func(refreshes ...*mcp.HarnessSkillRefresh) {
		stateLock.Lock()
		defer stateLock.Unlock()
		answer = refreshes
	}
	skills := newTestUrSkillRefresher(clock, log, home, func(ctx context.Context, args *mcp.HarnessSkillRefreshArgs) []*mcp.HarnessSkillRefresh {
		calls <- args
		stateLock.Lock()
		defer stateLock.Unlock()
		return answer
	})
	refresher := newUrGatewayRefresher(&urGatewayRefresherArgs{
		StateDirectory: skills.args.StateDirectory,
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
		Settings:       sidecar.DefaultGatewaySettings(),
		Executable:     func() (string, error) { return testUrSkillRefreshUrPath, nil },
		Skills:         skills,
		Clock:          clock,
		Log:            log,
	})
	check := refresher.check(func(ctx context.Context, harness string, cwd string) (bool, error) { return false, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		refresher.run(ctx)
	}()

	args := <-calls
	if args.Home != home || args.UrPath != testUrSkillRefreshUrPath || !slices.Equal(testUrSkillNames(args.Skills), testUrSkillNames(sidecar.SkillSet(sidecar.DefaultSidecarSettings()))) {
		t.Fatalf("the refresh at the start: %+v", args)
	}
	// a check past the interval wakes a refresh
	clock.Advance(interval)
	setAnswer(&mcp.HarnessSkillRefresh{Harness: "codex", Written: []string{sidecar.SkillName}})
	check(ctx, "codex", home)
	<-calls
	cancel()
	<-done

	// within the interval nothing is read; past it, a refresh
	refresher.refreshAll(context.Background())
	if len(calls) != 0 {
		t.Fatal("a refresh within the interval")
	}
	// an install being written: tried again at the next wake, nothing said
	clock.Advance(interval)
	setAnswer(&mcp.HarnessSkillRefresh{Harness: "codex", Refused: sidecar.ErrStorageHeld})
	refresher.refreshAll(context.Background())
	refresher.refreshAll(context.Background())
	if len(calls) != 2 {
		t.Fatalf("a held install was tried %d times", len(calls))
	}
	<-calls
	<-calls
	// a reason, and the skills left, each logged once until it changes
	for _, refresh := range []*mcp.HarnessSkillRefresh{
		{Harness: "codex", Refused: errors.New("installed by another ur")},
		{Harness: "codex", Refused: errors.New("installed by another ur")},
		{Harness: "codex", Left: []string{sidecar.SkillName}},
		{Harness: "codex", Left: []string{sidecar.SkillName}},
	} {
		clock.Advance(interval)
		setAnswer(refresh)
		refresher.refreshAll(context.Background())
		<-calls
	}
	if infos, warnings := log.counts(); infos != 1 || warnings != 2 {
		t.Errorf("%d infos and %d warnings, want 1 and 2: %v %v", infos, warnings, log.infos, log.warnings)
	}
}

// The names of skills, in order.
func testUrSkillNames(skills []*sidecar.SidecarSkill) []string {
	names := []string{}
	for _, skill := range skills {
		names = append(names, skill.Name)
	}
	return names
}

// Support switched on in the settings ur install and the daemon take their set from: the daemon's refresh writes
// Support's skill into the person's own install, and `ur status` lists it there, while the project's install, which the
// daemon never rewrites, is named as lacking it; switched off again, the refresh removes it.
func TestRefreshFollowsSwitchInStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the install names POSIX paths")
	}
	state, home := t.TempDir(), t.TempDir()
	previousHome, previousExecutable, previousSettings := urHarnessHome, urHarnessExecutable, urHarnessSkillSettings
	urHarnessHome = func() (string, error) { return home, nil }
	urHarnessExecutable = func() (string, error) { return testUrSkillRefreshUrPath, nil }
	t.Cleanup(func() {
		urHarnessHome, urHarnessExecutable, urHarnessSkillSettings = previousHome, previousExecutable, previousSettings
	})
	supportOff := sidecar.DefaultSidecarSettings()
	supportOff.Support.ServiceEnabled = false
	urHarnessSkillSettings = func() *sidecar.SidecarSettings { return supportOff }
	project := filepath.Join(home, "example")
	for _, directory := range []string{filepath.Join(home, ".codex"), project} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, directory := range []string{"", project} {
		args := &mcp.HarnessInstallArgs{
			Harness:          "codex",
			Home:             home,
			ProjectDirectory: directory,
			UrPath:           testUrSkillRefreshUrPath,
			StateDirectory:   state,
			Ingest:           sidecar.DefaultSidecarSettings().Ingest,
		}
		args.SetSkills(urHarnessSkillSettings())
		plan, err := mcp.PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	// the release's Installed names support already, behind its switch
	supportOn := sidecar.DefaultSidecarSettings()
	supportOn.Support.ServiceEnabled = true
	switchedOff := testUrSkillNames(sidecar.SkillSet(supportOff))
	switchedOn := testUrSkillNames(sidecar.SkillSet(supportOn))
	if slices.Contains(switchedOff, sidecar.SupportSkillName) || !slices.Contains(switchedOn, sidecar.SupportSkillName) {
		t.Fatalf("the switch does not decide support: off %v, on %v", switchedOff, switchedOn)
	}
	installedLine := func(where string, names []string) string {
		return fmt.Sprintf("skills:     codex in %s, %d installed (%s)", where, len(names), strings.Join(names, ", "))
	}
	settings := supportOn
	urHarnessSkillSettings = func() *sidecar.SidecarSettings { return settings }
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	log := &testUrSkillRefreshLog{Logger: sidecar.NewNoopLogger()}
	skills := newUrDaemonSkillRefresher(state, &sidecar.SidecarSettings{Ingest: sidecar.DefaultSidecarSettings().Ingest, Clock: clock}, log)
	var orderLock sync.Mutex

	status := func() string {
		t.Helper()
		cli, stdout, _ := newTestUrCli(filepath.Join(shortTestDirectory(t), "s"))
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		printUrStatusHarnesses(context.Background(), cli)
		return stdout.String()
	}
	supportPath := filepath.Join(home, ".agents", "skills", sidecar.SupportSkillName, "SKILL.md")

	skills.refresh(context.Background(), &orderLock)
	if _, err := os.Stat(supportPath); err != nil {
		t.Fatalf("Support's skill was not written: %v", err)
	}
	out := status()
	for _, line := range []string{
		installedLine("your own files", switchedOn) + "\n",
		installedLine("project \"example\"", switchedOff) + ", lacks this release's (sidecar-support)\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("status with the switch on lacks %q: %s", line, out)
		}
	}
	if strings.Contains(out, home) {
		t.Errorf("status printed a path: %s", out)
	}
	if _, err := os.Stat(filepath.Join(project, ".agents", "skills", sidecar.SupportSkillName, "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Support's skill was written into the project: %v", err)
	}

	settings = supportOff
	clock.Advance(sidecar.DefaultSkillSettings().InstalledRefreshInterval)
	skills.refresh(context.Background(), &orderLock)
	if _, err := os.Stat(supportPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Support's skill stayed once switched off: %v", err)
	}
	out = status()
	if line := installedLine("your own files", switchedOff) + "\n"; !strings.Contains(out, line) || strings.Contains(out, "lacks") {
		t.Errorf("status with the switch off lacks %q: %s", line, out)
	}
	if infos, warnings := log.counts(); infos != 2 || warnings != 0 {
		t.Errorf("%d infos and %d warnings, want 2 and 0: %v %v", infos, warnings, log.infos, log.warnings)
	}
}

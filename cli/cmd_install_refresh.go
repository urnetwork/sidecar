// The daemon keeps the integration skills ur install wrote into each person's own files in step with the release's set
// (DESIGN §16.7: "`ur` rewrites the set ... when it updates and when a feature turns on or off"; DESIGN-COMPUTE §20.9;
// HARNESS-818.md T23; QD-1643): mcp.RefreshHarnessSkills, on the refresher the gateway's harness settings use
// (cmd_gateway_refresh.go).
//
//	when     at the daemon's start and at each wake of the refresher, which each config check gives, at most once every
//	         SkillSettings.InstalledRefreshInterval
//	set      sidecar.SkillSet of the settings ur install takes its set from (urHarnessSkillSettings), so the daemon and
//	         ur install never write two sets over each other; read with its tiers outside the order lock
//	order    the plan and the writes hold the order lock each config check holds, and run before the gateway's step,
//	         so no check reads while a skill is half written
//	project  never rewritten: committed files (harness-plan-skill-rewrite-project); ur status names what a project's
//	         install lacks until it is installed again
//	refused  an install another ur wrote, under another home, with no skill record, or a path that is a link: nothing
//	         written for it, the reason logged once until it changes, as are the skills left because a person edited
//	         them; while ur install writes (the skill lock), nothing is said and the next wake tries again
//
// Safe for concurrent use.

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// What a urSkillRefresher runs on.
type urSkillRefresherArgs struct {
	// The instance's <state>, where the seals and the skill records are.
	StateDirectory string
	Ingest         *sidecar.SidecarIngestSettings
	// The settings the set is read from at each refresh, its interval too.
	Settings func() *sidecar.SidecarSettings
	// The person's home and ur's own absolute path: an install under another home, or by another ur, is left.
	Home       func() (string, error)
	Executable func() (string, error)
	Clock      sidecar.Clock
	Log        sidecar.Logger
	// The refresh itself, mcp.RefreshHarnessSkills where nil. A test replaces it.
	Refresh func(ctx context.Context, args *mcp.HarnessSkillRefreshArgs) []*mcp.HarnessSkillRefresh
}

// The daemon's refresh of the skills ur install wrote: see the file header.
type urSkillRefresher struct {
	args *urSkillRefresherArgs

	stateLock sync.Mutex
	// when the skills were last refreshed, zero for never
	refreshedAt time.Time
	// the reason last logged for each harness, "" for none
	harnessReasons map[string]string
}

func newUrSkillRefresher(args *urSkillRefresherArgs) *urSkillRefresher {
	return &urSkillRefresher{
		args:           args,
		harnessReasons: map[string]string{},
	}
}

// Whether a refresh is due, an interval having passed since the last, marking it refreshed now where it is.
func (self *urSkillRefresher) due(interval time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.args.Clock.Now()
	if !self.refreshedAt.IsZero() && now.Before(self.refreshedAt.Add(interval)) {
		return false
	}
	self.refreshedAt = now
	return true
}

// Whether reason is new for harness, keeping it as the one last logged.
func (self *urSkillRefresher) newReason(harness string, reason string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.harnessReasons[harness] == reason {
		return false
	}
	self.harnessReasons[harness] = reason
	return true
}

// Refreshes the skills where due: the set read first, outside orderLock, then the plan and the writes under it.
func (self *urSkillRefresher) refresh(ctx context.Context, orderLock *sync.Mutex) {
	settings := self.args.Settings()
	if settings == nil {
		settings = sidecar.DefaultSidecarSettings()
	}
	skillSettings := settings.Skill
	if skillSettings == nil {
		skillSettings = sidecar.DefaultSkillSettings()
	}
	if !self.due(skillSettings.InstalledRefreshInterval) {
		return
	}
	home, err := self.args.Home()
	if err == nil {
		var executable string
		executable, err = self.args.Executable()
		if err == nil {
			self.refreshFor(ctx, orderLock, settings, home, executable)
			return
		}
	}
	if self.newReason("", err.Error()) {
		self.args.Log.Warningf("[skills]the installed skills were not refreshed: %s", err)
	}
}

// One refresh of the installs home and executable name, to settings' set.
func (self *urSkillRefresher) refreshFor(ctx context.Context, orderLock *sync.Mutex, settings *sidecar.SidecarSettings, home string, executable string) {
	refresh := self.args.Refresh
	if refresh == nil {
		refresh = mcp.RefreshHarnessSkills
	}
	refreshArgs := &mcp.HarnessSkillRefreshArgs{
		StateDirectory: self.args.StateDirectory,
		Home:           home,
		UrPath:         executable,
		Skills:         sidecar.SkillSet(settings),
		Ingest:         self.args.Ingest,
	}
	refreshes := func() []*mcp.HarnessSkillRefresh {
		orderLock.Lock()
		defer orderLock.Unlock()
		return refresh(ctx, refreshArgs)
	}()
	held := false
	for _, harness := range refreshes {
		if errors.Is(harness.Refused, sidecar.ErrStorageHeld) {
			held = true
			continue
		}
		if harness.Wrote() {
			line := "[skills]" + harness.Harness + "'s skills brought to this release's set:"
			if 0 < len(harness.Written) {
				line += " written " + strings.Join(harness.Written, ", ")
			}
			if 0 < len(harness.Removed) {
				line += " removed " + strings.Join(harness.Removed, ", ")
			}
			self.args.Log.Info(line)
		}
		reason := ""
		switch {
		case harness.Refused != nil:
			reason = "not refreshed: " + harness.Refused.Error()
		case 0 < len(harness.Left):
			reason = "left as they are, changed since ur wrote them or not ur's: " + strings.Join(harness.Left, ", ") +
				"; ur install shows them and replaces them"
		}
		if self.newReason(harness.Harness, reason) && reason != "" {
			self.args.Log.Warningf("[skills]%s's skills %s", harness.Harness, reason)
		}
	}
	if held {
		// ur install writes now: the next wake reads again, nothing said
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refreshedAt = time.Time{}
	}
}

// The daemon's skills refresher: on the release's set ur install takes (urHarnessSkillSettings), under the person's home
// and ur's own path as ur install finds them.
func newUrDaemonSkillRefresher(stateDirectory string, settings *sidecar.SidecarSettings, log sidecar.Logger) *urSkillRefresher {
	return newUrSkillRefresher(&urSkillRefresherArgs{
		StateDirectory: stateDirectory,
		Ingest:         settings.Ingest,
		Settings:       func() *sidecar.SidecarSettings { return urHarnessSkillSettings() },
		Home:           func() (string, error) { return urHarnessHome() },
		Executable:     func() (string, error) { return urHarnessExecutable() },
		Clock:          settings.ClockOrReal(),
		Log:            log,
	})
}

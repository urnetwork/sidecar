// Only the lock holder may change shared entries. A replacement process recovers
// recorded entries whose live shape still matches.

package main

import (
	"github.com/urnetwork/sidecar/tunhelper"

	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// Only the shared table and rules need a recovery record.
type defaultEntries struct {
	Routes []route
	Rules  []rule
}

// A failed update must leave the previous complete record readable under the same lock.
func (self *helper) saveEntries(entries defaultEntries) error {
	path := filepath.Join(self.runDirectory, "default-traffic.json")
	if len(entries.Routes) == 0 && len(entries.Rules) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	file, err := os.CreateTemp(self.runDirectory, ".default-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(entries)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// Record the union before changes, then just what is still ours after the kernel replies.
func (self *tunnel) remember(routes []route, rules []rule) error {
	entries := defaultEntries{Rules: slices.Clone(self.rules)}
	for _, r := range rules {
		if !slices.Contains(entries.Rules, r) {
			entries.Rules = append(entries.Rules, r)
		}
	}
	for _, r := range slices.Concat(self.routes, routes) {
		if (r.Table == ownTable || r.Table == dnsTable) && !slices.Contains(entries.Routes, r) {
			entries.Routes = append(entries.Routes, r)
		}
	}
	return self.helper.saveEntries(entries)
}

// The lock can be busy briefly while another instance checks for stale entries.
type claimSettings struct {
	// Five additional probes cover a short recovery. Zero makes one attempt.
	retries int
	// Delay between probes. A nonpositive delay retries immediately.
	interval time.Duration
}

// Keep the wait for another instance bounded.
func defaultClaimSettings() *claimSettings {
	return &claimSettings{retries: 5, interval: 20 * time.Millisecond}
}

// Whether this tunnel carries default traffic now, which it does where no other tunnel of a helper's, and no other
// program, has the table or its rules.
func (self *tunnel) carry() bool {
	if self.carrying != nil {
		return true
	}
	settings := defaultClaimSettings()
	lock, err := self.helper.lock()
	for i := 0; i < settings.retries && err != nil; i += 1 {
		// another run may have it for the moment of a look at what is left
		time.Sleep(settings.interval)
		lock, err = self.helper.lock()
	}
	if err != nil {
		return false
	}
	if !self.helper.clearTable() || self.helper.tableInUse() {
		lock.Close()
		return false
	}
	self.carrying = lock
	return true
}

// Leave any failed deletions to recovery. A successor can install identical entries.
func (self *tunnel) letGo() {
	if self.carrying != nil {
		self.remember(nil, nil)
		self.rules = nil
		self.routes = slices.DeleteFunc(self.routes, func(r route) bool { return r.Table == ownTable || r.Table == dnsTable })
		self.confirmed = false
		self.carrying.Close()
		self.carrying = nil
	}
}

// Takes off what a run that died while it carried default traffic left.
func (self *helper) clearLeft() {
	if lock, err := self.lock(); err == nil {
		self.clearTable()
		lock.Close()
	}
}

func (self *helper) lock() (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(self.runDirectory, "default-traffic.lock"), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// The run directory belongs to root. An absent or damaged record never grants deletion rights.
func (self *helper) clearTable() bool {
	data, err := os.ReadFile(filepath.Join(self.runDirectory, "default-traffic.json"))
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	var entries defaultEntries
	if err != nil || json.Unmarshal(data, &entries) != nil {
		return false
	}
	rules, err := self.kernel.rules()
	if err != nil {
		return false
	}
	routes, err := self.kernel.routes()
	if err != nil {
		return false
	}
	var pending defaultEntries
	for _, r := range entries.Rules {
		if slices.ContainsFunc(rules, func(h heldRule) bool { return h.ours() && h.is(r) }) {
			if err := self.kernel.rule(r, false); err != nil && !errors.Is(err, unix.ENOENT) {
				pending.Rules = append(pending.Rules, r)
			}
		}
	}
	for _, r := range entries.Routes {
		if r.Table != ownTable && r.Table != dnsTable || !(r.Index > 0 && r.To.Bits() == 0 ||
			r.Table == ownTable && r.Index == 0 && (r.To.IsSingleIP() || slices.Contains(tunhelper.LocalRoutes(), r.To))) {
			continue
		}
		if slices.ContainsFunc(routes, func(h heldRoute) bool { return h.is(r) }) {
			if err := self.kernel.route(r, false); err != nil && !errors.Is(err, unix.ESRCH) {
				pending.Routes = append(pending.Routes, r)
			}
		}
	}
	return self.saveEntries(pending) == nil && len(pending.Rules) == 0 && len(pending.Routes) == 0
}

// Whether another program has a route in the table, or a rule that leads there, as an ur that runs as root does.
func (self *helper) tableInUse() bool {
	rules, rulesErr := self.kernel.rules()
	routes, routesErr := self.kernel.routes()
	if rulesErr != nil || routesErr != nil {
		return true
	}
	for _, held := range rules {
		if held.Table == ownTable || held.Table == dnsTable || held.Priority == mainFirst || held.Priority == ownTableAfter {
			return true
		}
	}
	for _, held := range routes {
		if held.Table == ownTable || held.Table == dnsTable {
			return true
		}
	}
	return false
}

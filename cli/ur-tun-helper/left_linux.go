// What outlives a tunnel if this program dies: the rules and the throws of default traffic, which name no interface. An
// interface takes everything else along. One tunnel of all carries default traffic at a time, and holds the lock of a
// file in /run/ur-tun-helper meanwhile, which goes with its program. Whoever gets the lock takes off what is there: a
// run that died left it.

package main

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// Whether this tunnel carries default traffic now, which it does where no other tunnel of a helper's, and no other
// program, has the table or its rules.
func (self *tunnel) carry() bool {
	if self.carrying != nil {
		return true
	}
	lock, err := self.helper.lock()
	for i := 0; i < 5 && err != nil; i += 1 {
		// another run may have it for the moment of a look at what is left
		time.Sleep(20 * time.Millisecond)
		lock, err = self.helper.lock()
	}
	if err != nil {
		return false
	}
	self.helper.clearTable()
	if self.helper.tableInUse() {
		lock.Close()
		return false
	}
	self.carrying = lock
	return true
}

func (self *tunnel) letGo() {
	if self.carrying != nil {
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

// Takes this program's rules and its routes of the table off, whoever put them on: only the lock's holder calls it.
func (self *helper) clearTable() {
	rules, _ := self.kernel.rules()
	for _, held := range rules {
		if held.protocol == protocol {
			self.kernel.rule(held.rule, false)
		}
	}
	routes, _ := self.kernel.routes()
	for _, held := range routes {
		if held.protocol == protocol && held.Table == ownTable {
			self.kernel.route(held.route, false)
		}
	}
}

// Whether another program has a route in the table, or a rule that leads there, as an ur that runs as root does.
func (self *helper) tableInUse() bool {
	rules, rulesErr := self.kernel.rules()
	routes, routesErr := self.kernel.routes()
	if rulesErr != nil || routesErr != nil {
		return true
	}
	for _, held := range rules {
		if held.Table == ownTable {
			return true
		}
	}
	for _, held := range routes {
		if held.Table == ownTable {
			return true
		}
	}
	return false
}

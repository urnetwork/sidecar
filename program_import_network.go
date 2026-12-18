//go:build !ios_extension && !sidecar_http

// The setup namespace can dial only a public answer issued for an approved host,
// and only over TCP 443. The namespace and every grant expire with the setup phase.

package sidecar

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// Implemented by the enclave daemon's resolver, never by the container.
type ProgramImportResolver interface {
	PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error)
}

// The byte log contains destinations and counts only, never paths, headers or bodies.
type ProgramImportUsage struct {
	Host   string `json:"host"`
	Bytes  uint64 `json:"bytes"`
	Denied bool   `json:"denied"`
}

// A pending lookup has no addresses. Only the latest lookup for a host may
// publish its answers, even when the resolver returns in a different order.
type importLookup struct {
	answers []netip.Addr
}

// Scoped to exactly one setup. Calls may overlap. Closing revokes all answers.
type ProgramImportNetwork struct {
	resolver  ProgramImportResolver
	check     *EgressAddressCheck
	allowed   []string
	stateLock sync.Mutex
	lookups   map[string]*importLookup
	usage     []ProgramImportUsage
}

// An exact name, or a subdomain of the specified registrable domain.
func (self *ProgramImportNetwork) listed(host string) bool {
	for _, name := range self.allowed {
		suffix, wildcard := strings.CutPrefix(name, "*.")
		if !wildcard && host == name || wildcard && strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// One refused answer invalidates every earlier answer for that host too.
func (self *ProgramImportNetwork) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	public := importPublicHost(host, false)
	listed := public && self.listed(host)
	self.stateLock.Lock()
	if self.lookups == nil {
		self.stateLock.Unlock()
		return nil, ErrProgramImportTree
	}
	if !listed {
		if public {
			self.usage = append(self.usage, ProgramImportUsage{Host: host, Denied: true})
		}
		self.stateLock.Unlock()
		return nil, ErrProgramImportTree
	}
	current := &importLookup{}
	self.lookups[host] = current
	self.stateLock.Unlock()
	var answers []netip.Addr
	err := ctx.Err()
	if err == nil {
		answers, err = self.resolver.PublicAddresses(ctx, host)
	}
	if err == nil {
		answers, err = self.check.CheckAll(answers)
	}
	cancelled := ctx.Err() != nil
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lookups[host] != current {
		return nil, ErrProgramImportTree
	}
	if err != nil || cancelled {
		delete(self.lookups, host)
		self.usage = append(self.usage, ProgramImportUsage{Host: host, Denied: true})
		return nil, ErrProgramImportTree
	}
	current.answers = slices.Clone(answers)
	return answers, nil
}

// Checked by the namespace's connection gate before dial and by the trusted byte counter.
func (self *ProgramImportNetwork) Permit(host, network string, destination netip.AddrPort, count uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	current := self.lookups[host]
	if current == nil || network != "tcp" || destination.Port() != 443 || !slices.Contains(current.answers, destination.Addr()) {
		return false
	}
	if count > 0 {
		self.usage = append(self.usage, ProgramImportUsage{Host: host, Bytes: count})
	}
	return true
}

// Closes only setup's DNS and connection grants. Install opens its own runtime namespace.
func (self *ProgramImportNetwork) close() []ProgramImportUsage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookups = nil
	return slices.Clone(self.usage)
}

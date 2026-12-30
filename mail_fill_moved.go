//go:build !ios_extension

// A login that was saved before its site's address came to another network is never offered for that address (DESIGN-NAMES.md,
// Q-NAME-11): the site there is another one now, and the password isn't its. It stays in the vault, to read and to change,
// and once the person saves it again it is offered again.
//
// Only an address made from a network's name can come to another network, and only through a claim. The server lists those
// for everybody (GET /names/addresses-moved), whole, so that nothing says which of them a person has a login for. The new
// network's site can open at any time, so the list is read again within minutes of a use. Without a list no login is offered
// below the root, where every such address is; a list that can't be read again stays in use for a day.

package sidecar

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// How long a list is used before it is read again, how long after a read that failed, and how long at most.
	mailFillMovedAge    = 5 * time.Minute
	mailFillMovedRetry  = time.Minute
	mailFillMovedMaxAge = 24 * time.Hour
	// How many pages of the server's list are read at most.
	mailFillMovedMaxPages = 100
)

// A binding's api that has the list.
type mailMovedAddresses interface {
	movedNameAddresses(ctx context.Context) (map[string]time.Time, error)
}

// The server's list as a vault uses it: each address with since when it is its present network's.
type mailFillMoved struct {
	// the root that networks' names are below, "" while it isn't known
	root  func() string
	read  func(ctx context.Context) (map[string]time.Time, error)
	clock Clock

	stateLock sync.Mutex
	// nil before the first list
	hostSinces map[string]time.Time
	readTime   time.Time
	nextRead   time.Time
}

// A record of which sites moved to another network and when, read through the given function and kept for a while.
func newMailFillMoved(root func() string, read func(ctx context.Context) (map[string]time.Time, error), clock Clock) *mailFillMoved {
	return &mailFillMoved{root: root, read: read, clock: clockOrReal(clock)}
}

// For each host that moved, since when. It reads again when its copy has aged, and forgets a copy too old to trust while reads
// fail.
func (self *mailFillMoved) sinces(ctx context.Context) map[string]time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if now := self.clock.Now(); !now.Before(self.nextRead) {
		if hostSinces, err := self.read(ctx); err == nil {
			self.hostSinces, self.readTime, self.nextRead = hostSinces, now, now.Add(mailFillMovedAge)
		} else {
			self.nextRead = now.Add(mailFillMovedRetry)
			if !now.Before(self.readTime.Add(mailFillMovedMaxAge)) {
				self.hostSinces = nil
			}
		}
	}
	return self.hostSinces
}

// sites, of a login that was last saved at saved, without those whose address came to another network since. nil keeps all.
func (self *mailFillMoved) standing(ctx context.Context, sites []string, saved time.Time) []string {
	if self == nil {
		return sites
	}
	root := canonicalNetworkLabelRoot(self.root())
	if root == "" {
		return sites
	}
	standing := make([]string, 0, len(sites))
	for _, site := range sites {
		host := strings.TrimPrefix(site, "https://")
		if below, ok := strings.CutSuffix(host, "."+root); ok {
			hostSinces := self.sinces(ctx)
			address := below[strings.LastIndexByte(below, '.')+1:] + "." + root
			if since, moved := hostSinces[address]; hostSinces == nil || moved && saved.Before(since) {
				continue
			}
		}
		standing = append(standing, site)
	}
	return standing
}

// mailFillSites without the sites that are another network's by now: what every fill goes by.
func (self *MailVault) fillSites(ctx context.Context, entry *protocol.VaultEntry, origin string) []string {
	return self.fillMoved.standing(ctx, mailFillSites(entry, origin, self.settings.FillSiteMaxCount), time.UnixMilli(int64(entry.GetUpdated())))
}

// The server's list, every page of it.
func (self *SidecarApi) movedNameAddresses(ctx context.Context) (map[string]time.Time, error) {
	hostSinces := map[string]time.Time{}
	after := ""
	for range mailFillMovedMaxPages {
		page := &struct {
			Addresses []*struct {
				Host    string `json:"host"`
				SinceMs int64  `json:"since_ms"`
			} `json:"addresses"`
			Next string `json:"next"`
		}{}
		target := self.settings.ApiUrl + "/names/addresses-moved"
		if after != "" {
			target += "?" + url.Values{"after": {after}}.Encode()
		}
		if err := self.sendJson(ctx, &sidecarApiRequest{
			route: "GET /names/addresses-moved", operation: "names_addresses_moved", method: http.MethodGet, url: target,
		}, nil, page); err != nil {
			return nil, err
		}
		for _, address := range page.Addresses {
			if address != nil && address.Host != "" && 0 < address.SinceMs {
				hostSinces[strings.ToLower(address.Host)] = time.UnixMilli(address.SinceMs)
			}
		}
		if page.Next == "" {
			return hostSinces, nil
		}
		after = page.Next
	}
	return nil, fmt.Errorf("%w: a list of addresses without an end", ErrSidecarApiReply)
}

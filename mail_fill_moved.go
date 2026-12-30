//go:build !ios_extension

// A login that was saved before its site's address came to another network is never offered for that address (DESIGN-NAMES.md,
// Q-NAME-11): the site there is another one now, and the password isn't its. It stays in the vault, to read and to change,
// and once the person saves it again it is offered again.
//
// Only an address made from a network's name can come to another network, and only through a claim. The server lists those
// for everybody (GET /names/addresses-moved), whole, so that nothing says which of them a person has a login for. The new
// network's site can open at any time, so the list is read again within minutes of a use. Without a list no login is offered
// or filled below the root, where every such address is, whether the server can't be read, the app was opened for one fill
// and has no api yet, or the copy of Apple's extension is old: ErrMailFillUnchecked, by which a sheet says that it can't
// fill right now. A list that can't be read again stays in use for a day. Passkeys are held to the same.

package sidecar

import (
	"context"
	"errors"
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

// Whether the site's address came to another network can't be known now, so nothing is offered or filled there. A sheet
// reads it as mail that isn't ready.
var ErrMailFillUnchecked = fmt.Errorf("mail fill: it isn't known yet whether the site's address came to another network: %w", ErrMailUnbound)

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

// The api that a read asks: the bound one, or, since a fill binds its readers alone, that of the generation it runs in. Nil
// where neither has one.
func (self *MailClient) readApiWithLock() MailApi {
	if self.binding != nil && self.binding.Api != nil {
		return self.binding.Api
	}
	if run, ok := self.componentRun.(interface{ mailApi() MailApi }); ok {
		return run.mailApi()
	}
	return nil
}

// The server's list through the api of now. ErrMailUnbound while there is none.
func (self *MailClient) movedNameAddresses(ctx context.Context) (map[string]time.Time, error) {
	api, ok := func() MailApi {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.readApiWithLock()
	}().(mailMovedAddresses)
	if !ok {
		return nil, ErrMailUnbound
	}
	return api.movedNameAddresses(ctx)
}

// The root that networks' names are below: the network's own row's, or, before this device knows its label, the one that the
// host's table names.
func (self *MailClient) fillMovedRoot() string {
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	if row.Root == "" && self.sidecar != nil && self.sidecar.settings != nil {
		return self.sidecar.settings.UserRoot
	}
	return row.Root
}

// For each host that moved, since when. It reads again when its copy has aged, and forgets a copy too old to trust while reads
// fail. A read that nobody was asked, with no api yet or for a fill that ended, is made at the next use.
func (self *mailFillMoved) sinces(ctx context.Context) map[string]time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if now := self.clock.Now(); !now.Before(self.nextRead) {
		if hostSinces, err := self.read(ctx); err == nil {
			self.hostSinces, self.readTime, self.nextRead = hostSinces, now, now.Add(mailFillMovedAge)
		} else {
			if ctx.Err() == nil && !errors.Is(err, ErrMailUnbound) {
				self.nextRead = now.Add(mailFillMovedRetry)
			}
			if !now.Before(self.readTime.Add(mailFillMovedMaxAge)) {
				self.hostSinces = nil
			}
		}
	}
	return self.hostSinces
}

// The root, and when the list in use was read. False while there is no list.
func (self *mailFillMoved) checked() (string, time.Time, bool) {
	if self == nil {
		return "", time.Time{}, false
	}
	root := canonicalNetworkLabelRoot(self.root())
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return root, self.readTime, root != "" && self.hostSinces != nil
}

// sites, of a login that was last saved at saved, without those whose address came to another network since, and whether one
// is left out because that can't be known now. nil, a vault that no mail client opened, keeps all.
func (self *mailFillMoved) standing(ctx context.Context, sites []string, saved time.Time) (standing []string, unchecked bool) {
	if self == nil {
		return sites, false
	}
	root := canonicalNetworkLabelRoot(self.root())
	if root == "" {
		return sites, false
	}
	standing = make([]string, 0, len(sites))
	for _, site := range sites {
		host := strings.TrimPrefix(site, "https://")
		if below, ok := strings.CutSuffix(host, "."+root); ok {
			hostSinces := self.sinces(ctx)
			address := below[strings.LastIndexByte(below, '.')+1:] + "." + root
			if hostSinces == nil {
				unchecked = true
				continue
			}
			if since, moved := hostSinces[address]; moved && saved.Before(since) {
				continue
			}
		}
		standing = append(standing, site)
	}
	return standing, unchecked
}

// nil where rpId's address is still the one that entry was saved for: ErrMailPasskeyRpMismatch once it came to another
// network, and ErrMailFillUnchecked while that can't be known.
func (self *MailVault) checkPasskeySite(ctx context.Context, entry *protocol.VaultEntry, rpId string) error {
	standing, unchecked := self.fillMoved.standing(ctx, []string{"https://" + rpId}, time.UnixMilli(int64(entry.GetUpdated())))
	switch {
	case unchecked:
		return ErrMailFillUnchecked
	case len(standing) == 0:
		return ErrMailPasskeyRpMismatch
	}
	return nil
}

// mailFillSites without the sites that are another network's by now, or may be: what every fill goes by.
func (self *MailVault) fillSites(ctx context.Context, entry *protocol.VaultEntry, origin string) (sites []string, unchecked bool) {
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

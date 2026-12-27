// FakeOauthIssuer's egress (DESIGN-COMPUTE §25.8; CONN-M13-02's sidecar.ServiceEgressDialer, which FETCH's
// SidecarEgress fills in a release): the dialer a test hands sidecar.NewServiceEgress, with the issuer's RootCAs, so a
// connection's code exchange, refreshes, userinfo and revocations reach the fake through CONN's own egress code.
//
// Each window resolves a host the issuer's listener serves (its own and those of issuers Beside it) to one address of
// 198.51.100.0/24 drawn for the host, RFC 5737's documentation space, which stands for a public address and passes the
// egress's floor, and dials the listener for that host at that address alone: any other host fails
// ErrFakeHostUnserved, and a dial to an address the window did not answer sidecar.ErrServiceEgressAddressRefused. Under
// auto a window reports the exit it was asked to pin, or else a new one drawn from the seed (skipping those it was told
// to exclude), in the country it was asked to prefer; an exit the test made leave (ExitLeaves) answers
// sidecar.ErrServiceEgressExitGone, at its opening, its lookups and its dials alike, so CONN's replacement of an exit
// runs as it would. Every window is logged with what it was asked and the exit it reported (Windows).
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// One window the egress opened: what it was asked, the exit it reported, and the hosts it resolved.
type FakeOauthEgressWindow struct {
	// Its place in the log, from 0.
	Index   int
	Egress  sidecar.AclComputeEgress
	Exit    string
	Exclude []sidecar.Id
	// Under auto, the exit it reported: the one asked for, or one drawn; zero otherwise.
	ClientId sidecar.Id
	Country  string
	// Whose window it is to keep, nil for no one's.
	Keep *sidecar.Id
	// The hosts its lookups resolved, in order.
	Lookups []string
}

// See the file header.
type FakeOauthEgress struct {
	issuer *FakeOauthIssuer

	stateLock      sync.Mutex
	goneClientIds  map[sidecar.Id]bool
	windows        []*FakeOauthEgressWindow
	drawnExitCount int
}

// The issuer's egress, one per issuer.
func (self *FakeOauthIssuer) Egress() *FakeOauthEgress {
	return self.egress
}

func newFakeOauthEgress(issuer *FakeOauthIssuer) *FakeOauthEgress {
	return &FakeOauthEgress{
		issuer:        issuer,
		goneClientIds: map[sidecar.Id]bool{},
	}
}

// The address a host resolves to: 198.51.100.<1-254>, drawn from the host's name.
func fakeOauthEgressAddr(host string) netip.Addr {
	digest := sha256.Sum256([]byte("computetest oauth egress " + host))
	return netip.AddrFrom4([4]byte{198, 51, 100, 1 + digest[0]%254})
}

// From now on the exit answers sidecar.ErrServiceEgressExitGone, as one that has left the network.
func (self *FakeOauthEgress) ExitLeaves(clientId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.goneClientIds[clientId] = true
}

// Every window opened, in order.
func (self *FakeOauthEgress) Windows() []*FakeOauthEgressWindow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	windows := make([]*FakeOauthEgressWindow, 0, len(self.windows))
	for _, window := range self.windows {
		copied := *window
		copied.Exclude = slices.Clone(window.Exclude)
		copied.Lookups = slices.Clone(window.Lookups)
		windows = append(windows, &copied)
	}
	return windows
}

// A window for args (sidecar.ServiceEgressDialer).
func (self *FakeOauthEgress) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a window without its arguments", ErrFakeOauthArgs)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	window := &FakeOauthEgressWindow{
		Index:   len(self.windows),
		Egress:  args.Egress,
		Exit:    args.Exit,
		Exclude: slices.Clone(args.Exclude),
		Keep:    args.Keep,
	}
	if args.Egress == sidecar.AclComputeEgressAuto {
		window.Country = args.Country
		if args.ClientId != nil {
			if self.goneClientIds[*args.ClientId] {
				return nil, sidecar.ErrServiceEgressExitGone
			}
			window.ClientId = *args.ClientId
		} else {
			for {
				self.drawnExitCount += 1
				clientId, err := sidecar.IdFromBytes(fakeBytes(self.issuer.seed, "oauth egress exit "+strconv.Itoa(self.drawnExitCount), 16))
				if err != nil {
					return nil, err
				}
				if !self.goneClientIds[clientId] && !slices.Contains(args.Exclude, clientId) {
					window.ClientId = clientId
					break
				}
			}
		}
	}
	self.windows = append(self.windows, window)
	return &fakeOauthEgressSession{egress: self, window: window}, nil
}

// One window: every lookup and dial reaches the issuer's listener, until its exit leaves.
type fakeOauthEgressSession struct {
	egress *FakeOauthEgress
	window *FakeOauthEgressWindow
}

// The exit the window reported, and its country.
func (self *fakeOauthEgressSession) Exit() (sidecar.Id, string) {
	self.egress.stateLock.Lock()
	defer self.egress.stateLock.Unlock()
	return self.window.ClientId, self.window.Country
}

// Whether the window's exit has left.
func (self *fakeOauthEgressSession) gone() bool {
	self.egress.stateLock.Lock()
	defer self.egress.stateLock.Unlock()
	return self.window.Egress == sidecar.AclComputeEgressAuto && self.egress.goneClientIds[self.window.ClientId]
}

// A host the listener serves, at its one drawn address.
func (self *fakeOauthEgressSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if self.gone() {
		return nil, sidecar.ErrServiceEgressExitGone
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if self.egress.issuer.https.handler(host) == nil {
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
	}
	func() {
		self.egress.stateLock.Lock()
		defer self.egress.stateLock.Unlock()
		self.window.Lookups = append(self.window.Lookups, host)
	}()
	return []netip.Addr{fakeOauthEgressAddr(host)}, nil
}

// The listener, for host at the address Resolve answered for it, which addrs must hold.
func (self *fakeOauthEgressSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if self.gone() {
		return nil, sidecar.ErrServiceEgressExitGone
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !slices.Contains(addrs, fakeOauthEgressAddr(host)) {
		return nil, fmt.Errorf("%w: %s at none of %v", sidecar.ErrServiceEgressAddressRefused, host, addrs)
	}
	return self.egress.issuer.https.dialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// Nothing to release: the listener outlives every window.
func (self *fakeOauthEgressSession) Close() error {
	return nil
}

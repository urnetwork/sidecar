// A name at the TLS edge, as a net.Listener (§58.5, §58.7). TLS ends on the device, with the network's own key, which
// this program never sees; what it accepts are connections that carry plain HTTP/1.1, so http.Serve reads them.

package ur

import (
	"context"
	"net"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// Who may open a published name. The person sees what the program proposes and chooses.
const (
	// people of the network, signed in. The one that is proposed where a program names none
	AudienceMembers = "members"
	// anybody signed in with a URnetwork account
	AudienceAccounts = "accounts"
	// the accounts that the person invited
	AudienceInvited = "invited"
	// anybody who has the link
	AudienceLink = "link"
	// anybody
	AudiencePublic = "public"
)

// How a name is published.
type ListenConfig struct {
	// an Audience, proposed to the person
	Audience string
	// how long, proposed to the person; zero for the network's own default
	Duration time.Duration
}

// Publishes a name of the person's network, as "tls/443/notes" for https://notes.<network>.ur.network, or "tls/443/@"
// for the network's own name. The first time, the person is asked who may open it and for how long, and the call waits.
// ErrRefused is a no. In a browser it is ErrCannotListen, which names the devices that can.
func ListenTls(address string) (*TlsListener, error) {
	return (&ListenConfig{}).ListenTls(context.Background(), address)
}

// See the function ListenTls.
func (self *ListenConfig) ListenTls(ctx context.Context, address string) (*TlsListener, error) {
	listener, result, err := openListener(ctx, wire.AreaTls, openTls, &wire.ListenRequest{Address: address, Audience: self.Audience, DurationMillis: self.Duration.Milliseconds()})
	if err != nil {
		return nil, err
	}
	return &TlsListener{streamListener: listener, result: result}, nil
}

// A published name.
type TlsListener struct {
	*streamListener
	result *wire.ListenResult
}

var _ net.Listener = (*TlsListener)(nil)

// Where visitors open it, as "https://notes.home.ur.network".
func (self *TlsListener) Url() string {
	return self.result.Url
}

// Who may open it, as the person chose.
func (self *TlsListener) Audience() string {
	return self.result.Audience
}

// When it ends, the zero time for a name that stays.
func (self *TlsListener) Expires() time.Time {
	if self.result.ExpiresMillis == 0 {
		return time.Time{}
	}
	return time.UnixMilli(self.result.ExpiresMillis)
}

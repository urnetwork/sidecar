// ur login --invite (DESIGN §7.5, TEAM-M6-04): a person joins a Team with the link they were sent. Their own sign-in
// accepts it, as one command that names the invite and the bearer's SHA-256, which the consent page shows, while the
// bearer goes in a header api logs nowhere. The answer's auth key enrolls this device, which then asks the inviting
// device to let it in, with a proof made from the link's client-only fragment. That fragment goes to the daemon alone,
// and nothing here prints the link.

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The header the accept takes the bearer in (server's model.NetworkInviteBearerHeader).
const urInviteBearerHeader = "X-UR-Invite-Bearer"

// The invite a login accepts, and once api took it, the membership it gave the person.
type urLoginInvite struct {
	link     string
	invite   *sidecar.MemberInvite
	memberId sidecar.Id
}

// The invite of the link --invite names, whole: one without its fragment could never get a device let in.
func newUrLoginInvite(link string) (*urLoginInvite, error) {
	link = strings.TrimSpace(link)
	// what the apps send is a page's address, which has the invite behind its "#"
	if page, invite, ok := strings.Cut(link, "#"); ok && strings.HasPrefix(page, "https://") {
		link = invite
	}
	invite, err := sidecar.ParseMemberInvite(link, nil)
	if err != nil || invite.Fragment() == nil {
		return nil, errors.New("--invite takes the whole link that you were sent, from its start to its end, in quotes")
	}
	return &urLoginInvite{link: link, invite: invite}, nil
}

func (self *urLoginInvite) erase() {
	self.link = ""
	self.invite.Erase()
}

// Says what it is and nothing it holds.
func (self *urLoginInvite) String() string {
	return "urLoginInvite{}"
}

func (self *urLoginInvite) GoString() string {
	return self.String()
}

// The accept, which names the invite and never its bearer.
func (self *urLoginInvite) command() (*sidecar.AdminCommand, error) {
	bearerSha256 := sha256.Sum256([]byte(self.invite.Bearer()))
	return urAdminCommand(http.MethodPost, "/network/member-invite-accept", map[string]any{
		"invite_id": self.invite.InviteId(), "bearer_sha256": hex.EncodeToString(bearerSha256[:]),
	})
}

// What the link vouches for, for the enrollment: the device holds the first log it reads to it.
func (self *urLoginInvite) anchor() *urEnrollAnchor {
	anchor := self.invite.Fragment().EnrollAnchor()
	return &urEnrollAnchor{GenesisSha256: anchor.GenesisSha256, HeadVersion: anchor.HeadVersion, HeadChain: anchor.HeadChain}
}

func (self *urLoginInvite) header() http.Header {
	header := http.Header{}
	header.Set(urInviteBearerHeader, self.invite.Bearer())
	return header
}

// This device's auth key in the accept's answer.
func (self *urLoginInvite) authKey(body []byte) (string, error) {
	result := &struct {
		MemberId       *sidecar.Id `json:"member_id"`
		WaitingForSeat bool        `json:"waiting_for_seat"`
		AuthKey        string      `json:"auth_key"`
		Error          *struct {
			Message string `json:"message"`
		} `json:"error"`
	}{}
	if err := json.Unmarshal(body, result); err != nil {
		return "", errors.New("the answer to the invite does not parse")
	}
	switch {
	case result.Error != nil:
		// a fixed text, which names neither the address nor the bearer
		return "", fmt.Errorf("the invite wasn't accepted: %s", sidecar.HarnessSanitizeLine(result.Error.Message))
	case result.MemberId == nil || *result.MemberId == (sidecar.Id{}):
		return "", errors.New("the answer to the invite names no membership")
	case result.WaitingForSeat:
		return "", errors.New("you've joined the team, but all its paid seats are taken. You get a mail when you have one. " +
			"Then run the same command again. If the invite has ended by then, ask the team for a new one")
	case result.AuthKey == "":
		// a second answer to the same command, whose first was lost: the server keeps no key
		return "", errors.New("the invite is accepted, but the answer with this device's key was lost. Run the same command again for a new one")
	}
	if _, err := sidecar.ParseAuthKey(result.AuthKey, nil); err != nil {
		return "", errors.New("the answer to the invite holds no auth key")
	}
	self.memberId = *result.MemberId
	return result.AuthKey, nil
}

var errUrInviteNetwork = errors.New("this isn't the network your link was made for, so this device asked for nothing")

// The daemon refused what the link vouches for, against the log or the anchor this device keeps.
func isUrInviteOfAnotherNetwork(err error) bool {
	return err != nil && strings.Contains(err.Error(), sidecar.ErrSidecarAnchorMismatch.Error())
}

// Asks the inviting device to let this one in, once it is enrolled. A join the daemon keeps goes to api again by itself,
// so only one it did not take fails.
func (self *urLoginInvite) askToJoin(ctx context.Context, cli *urCli, networkId *sidecar.Id) error {
	network := ""
	if networkId != nil {
		network = networkId.String()
	}
	err := cli.callDaemon(ctx, sidecar.DaemonMethodMembersJoinAsk, &sidecar.DaemonMembersJoinAskParams{Network: network, Link: self.link, MemberId: self.memberId}, true, nil)
	if err == nil {
		return nil
	}
	state := &sidecar.DaemonMembersJoinStateReply{}
	if stateErr := cli.callDaemon(ctx, sidecar.DaemonMethodMembersJoinState, &sidecar.DaemonMembersParams{Network: network}, false, state); stateErr == nil && (state.Waits || state.LetIn) {
		return nil
	}
	if isUrInviteOfAnotherNetwork(err) {
		return fmt.Errorf("%w. Tell the person who invited you, and sign this device out with ur logout", errUrInviteNetwork)
	}
	return fmt.Errorf("this device is signed in, but it couldn't ask to be let in: %w", err)
}

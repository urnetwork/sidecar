// What an invitation is for, before ur login --invite uses the person's sign-in (DESIGN §7.5, DESIGN-UI TM2): the Team,
// the role, who invites and until when, which the bearer alone opens, and the person's yes. A refusal says why, and
// nothing was joined.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
)

const urInviteReadPath = "/network/member-invite-read"

// Why an invitation can't be used, by the server's code.
var urInviteRefusalWords = map[string]string{
	"invite_invalid":         "this invitation doesn't exist any more, or the link isn't whole: ask for a new one",
	"invite_expired":         "this invitation has ended: ask for a new one",
	"invite_other_email":     "this invitation is for another address: sign in with the one it was sent to",
	"invite_inviter_sign_in": "the person who invited you has to sign in again first: ask them to",
	"invite_already_member":  "you're a member of this team already: ur login signs this device in",
	"invite_keys_used":       "this invitation was used on as many devices as it may be: ask for a new one",
}

type urInviteReading struct {
	NetworkName  string    `json:"network_name"`
	InvitedRole  string    `json:"invited_role"`
	InviterEmail string    `json:"inviter_email"`
	ExpireTime   time.Time `json:"expire_time"`
	Accepted     bool      `json:"accepted"`
	// when the name went to this network from another, 0 where it did not lately
	NameChangedMs int64 `json:"name_changed_ms"`
	Error         *struct {
		Message string `json:"message"`
		Code    string `json:"code"`
	} `json:"error"`
}

// The words of a refusal of the server's, by its code, or its own.
func urInviteRefusal(code string, message string) error {
	if words := urInviteRefusalWords[code]; words != "" {
		return errors.New(words)
	}
	return errors.New("this invitation can't be used: " + sidecar.HarnessSanitizeLine(message))
}

// Asks api what the invitation is for. The bearer goes in the body, which api logs nowhere, and no error repeats it.
func readUrInvite(ctx context.Context, client *http.Client, settings *urSignupSettings, apiUrl string, invite *urLoginInvite) (*urInviteReading, error) {
	reading := &urInviteReading{}
	status, body, err := urApiPost(ctx, client, settings, apiUrl, urInviteReadPath, "", map[string]string{"invite_bearer": invite.invite.Bearer()}, nil)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		return nil, errors.New("couldn't read what this invitation is for: URnetwork wasn't reached. Try again")
	case status == http.StatusTooManyRequests:
		return nil, errors.New("this invitation was looked at too often: wait a few minutes, and try again")
	case status/100 != 2:
		return nil, fmt.Errorf("couldn't read what this invitation is for (%d). Try again later", status)
	case json.Unmarshal(body, reading) != nil:
		return nil, errors.New("couldn't read what this invitation is for: the answer does not parse")
	case reading.Error != nil:
		return nil, urInviteRefusal(reading.Error.Code, reading.Error.Message)
	case reading.NetworkName == "" || reading.InvitedRole == "":
		return nil, errors.New("couldn't read what this invitation is for: the answer names no team")
	}
	return reading, nil
}

// Its lines, for the person to read. The names are a stranger's words.
func (self *urInviteReading) lines() []string {
	lines := []string{fmt.Sprintf("an invitation to the team %s, as %s", self.NetworkName, self.InvitedRole)}
	if 0 < self.NameChangedMs {
		lines = append(lines, "  this name changed hands on "+time.UnixMilli(self.NameChangedMs).Local().Format("2006-01-02")+": make sure that it is the team you mean")
	}
	if self.InviterEmail != "" {
		lines = append(lines, "  from "+self.InviterEmail)
	}
	switch {
	case self.Accepted:
		lines = append(lines, "  you've accepted it: this signs in one more device")
	case !self.ExpireTime.IsZero():
		lines = append(lines, "  until "+self.ExpireTime.Local().Format("2006-01-02 15:04"))
	}
	for index, line := range lines {
		lines[index] = sidecar.HarnessSanitizeLine(line)
	}
	return lines
}

// Shows what the invitation is for and asks. Whether the person goes on.
func reviewUrLoginInvite(ctx context.Context, cli *urCli, invite *urLoginInvite) (bool, error) {
	apiUrl, err := urPersonApiUrl(cli)
	if err != nil {
		return false, err
	}
	client := &http.Client{
		Timeout: cli.settings.CallTimeout,
		// the bearer goes to api alone
		CheckRedirect: func(request *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	reading, err := readUrInvite(ctx, client, cli.settings.Signup, apiUrl, invite)
	if err != nil {
		return false, err
	}
	for _, line := range reading.lines() {
		cli.printf("%s\n", line)
	}
	return confirmOnTty(cli, "Join this team with your URnetwork sign-in?")
}

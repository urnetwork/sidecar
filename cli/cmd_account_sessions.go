// ur account sessions: where the person is signed in, and ending it there (DESIGN-UI.md A4; DESIGN.md owner decision
// 1430). The words are the apps' own.
//
//	ur account sessions                 GET /network/sessions, every page
//	ur account sessions end <session>   POST /network/revoke-session, after a yes on /dev/tty
//	ur account sessions end --others    POST /network/revoke-other-sessions, the same. The server keeps two: ur's sign-in
//	                                    for this command, which ends with it, and this computer's own, which the daemon
//	                                    names (team.own)
//
// The sign-in that the command itself used is in no list, since it is gone when the command ends.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// One session as the server lists it.
type urAccountSession struct {
	SessionId  sidecar.Id `json:"session_id"`
	Kind       string     `json:"kind"`
	ClientKind string     `json:"client_kind"`
	CreateTime *time.Time `json:"create_time"`
	LastUsed   *struct {
		UnixTime     int64  `json:"unix_time"`
		City         string `json:"city"`
		Country      string `json:"country"`
		DeviceType   string `json:"device_type"`
		Distribution string `json:"distribution"`
	} `json:"last_used"`
}

var urSessionDeviceWords = map[string]string{
	"android": "Android", "ios": "iOS", "macos": "macOS", "windows": "Windows", "linux": "Linux", "web": "Web", "cli": "Command line", "server": "Server",
}

var urSessionClientWords = map[string]string{
	"hosted_proxy": "Hosted proxy", "api_key": "API client", "device": "Paired device", "legacy": "Other client",
}

var urSessionKindWords = map[string]string{
	"password": "Password", "verify": "Verification code", "google": "Google", "apple": "Apple", "microsoft": "Microsoft", "x": "X", "wallet": "Wallet",
	"seedphrase": "Recovery phrase", "auth_code": "Auth code", "device_adopt": "Device pairing", "signup": "New account", "sso": "Single sign-on",
	"terminal": "For one command of ur",
}

// What the person knows the session by: its device, or the client that owns it.
func (self *urAccountSession) name() string {
	if words := urSessionClientWords[self.ClientKind]; words != "" && self.ClientKind != "device" {
		return words
	}
	if self.LastUsed != nil {
		if strings.HasPrefix(self.LastUsed.Distribution, "extension_") {
			return "Browser extension"
		}
		if words := urSessionDeviceWords[self.LastUsed.DeviceType]; words != "" {
			return words
		}
	}
	if words := urSessionClientWords[self.ClientKind]; words != "" {
		return words
	}
	return "Unknown device"
}

func (self *urAccountSession) place() string {
	if self.LastUsed == nil {
		return ""
	}
	places := []string{}
	for _, place := range []string{self.LastUsed.City, self.LastUsed.Country} {
		if place = sidecar.HarnessSanitizeLine(place); place != "" {
			places = append(places, place)
		}
	}
	return strings.Join(places, ", ")
}

func (self *urAccountSession) line(ownSessionId *sidecar.Id) string {
	parts := []string{self.SessionId.String(), self.name()}
	if ownSessionId != nil && *ownSessionId == self.SessionId {
		parts[1] += " (this computer)"
	}
	if words := urSessionKindWords[self.Kind]; words != "" {
		parts = append(parts, words)
	}
	if place := self.place(); place != "" {
		parts = append(parts, place)
	}
	if self.CreateTime != nil {
		parts = append(parts, "signed in "+urAdminTeamDay(*self.CreateTime))
	}
	if self.LastUsed != nil && 0 < self.LastUsed.UnixTime {
		parts = append(parts, "last used "+time.Unix(self.LastUsed.UnixTime, 0).UTC().Format("2006-01-02 15:04 UTC"))
	} else {
		parts = append(parts, "last use unavailable")
	}
	return strings.Join(parts, "  ")
}

// Every session but the one of this very sign-in. The server's pages end with an empty cursor.
func readUrSessions(ctx context.Context, person *urPersonSignIn) ([]*urAccountSession, error) {
	sessions, listed := []*urAccountSession{}, map[sidecar.Id]bool{}
	cursors := map[string]bool{}
	for cursor := ""; ; {
		page := &struct {
			Sessions   []*urAccountSession `json:"sessions"`
			NextCursor string              `json:"next_cursor"`
		}{}
		path := "/network/sessions"
		if cursor != "" {
			path += "?cursor=" + url.QueryEscape(cursor)
		}
		if err := person.send(ctx, http.MethodGet, path, nil, page); err != nil {
			return nil, err
		}
		for _, session := range page.Sessions {
			if session == nil || listed[session.SessionId] || person.sessionId != nil && *person.sessionId == session.SessionId {
				continue
			}
			listed[session.SessionId] = true
			sessions = append(sessions, session)
		}
		if page.NextCursor == "" {
			return sessions, nil
		}
		if cursors[page.NextCursor] {
			return nil, errors.New("the server's list of sessions didn't end: try again")
		}
		cursors[page.NextCursor] = true
		cursor = page.NextCursor
	}
}

// The session that this computer works by in the sign-in's network, nil where it hosts none there or can't tell.
func readUrOwnSession(ctx context.Context, cli *urCli, networkId sidecar.Id) *sidecar.Id {
	own := &urTeamOwnReply{}
	if err := cli.callDaemon(ctx, urMethodTeamOwn, &urTeamOwnParams{Network: networkId.String()}, false, own); err != nil || own.NetworkId != networkId {
		return nil
	}
	return own.SessionId
}

func runUrSessions(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	sessions, err := readUrSessions(ctx, person)
	if err != nil {
		return err
	}
	if len(sessions) == 0 {
		cli.printf("No active sessions\n")
		return nil
	}
	ownSessionId := readUrOwnSession(ctx, cli, person.networkId)
	for _, session := range sessions {
		cli.printf("%s\n", session.line(ownSessionId))
	}
	return nil
}

// What the server answers of a session's end.
type urSessionEnd struct {
	Status       string `json:"status"`
	State        string `json:"state"`
	RevokedCount int    `json:"revoked_count"`
}

func (self *urSessionEnd) enforced() bool {
	return self.Status == "revoked" || self.Status == "already_revoked" || self.State == "enforced" || self.State == "complete"
}

// One end, asked of the server again with the same operation where its answer was lost, which ends nothing twice.
func endUrSessions(ctx context.Context, person *urPersonSignIn, path string, body map[string]any) (*urSessionEnd, error) {
	body["operation_id"] = sidecar.NewId()
	var err error
	for range 2 {
		ended := &urSessionEnd{}
		var refused *urPersonApiError
		if err = person.send(ctx, http.MethodPost, path, body, ended); err == nil {
			if !ended.enforced() {
				return nil, errors.New("the server didn't say that it is done. ur account sessions shows who is still signed in")
			}
			return ended, nil
		}
		if errors.As(err, &refused) && refused.status/100 == 4 {
			return nil, err
		}
	}
	return nil, fmt.Errorf("the answer didn't come: %w. ur account sessions shows who is still signed in", err)
}

func runUrSessionEnd(ctx context.Context, cli *urCli, person *urPersonSignIn, sessionId sidecar.Id) error {
	sessions, err := readUrSessions(ctx, person)
	if err != nil {
		return err
	}
	var session *urAccountSession
	for _, listed := range sessions {
		if listed.SessionId == sessionId {
			session = listed
		}
	}
	if session == nil {
		return errors.New("no such session: ur account sessions lists them")
	}
	ownSessionId := readUrOwnSession(ctx, cli, person.networkId)
	effect := fmt.Sprintf("%s will be signed out.", session.name())
	switch place := session.place(); {
	case ownSessionId != nil && *ownSessionId == sessionId:
		effect = "This is this computer's own session. ur here will be signed out."
	case session.ClientKind == "hosted_proxy":
		effect = "This hosted proxy will stop working. Create a new one to replace it."
	case place != "":
		effect = fmt.Sprintf("%s in %s will be signed out.", session.name(), place)
	}
	if confirmed, err := person.confirm(cli, "Sign out this session?", session.line(ownSessionId), effect); err != nil || !confirmed {
		return err
	}
	if _, err := endUrSessions(ctx, person, "/network/revoke-session", map[string]any{"session_id": sessionId}); err != nil {
		return err
	}
	cli.printf("signed out %s\n", sessionId)
	return nil
}

func runUrSessionsEndOthers(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	body := map[string]any{}
	stays := "ur on this computer is signed out too, if it uses this account."
	if ownSessionId := readUrOwnSession(ctx, cli, person.networkId); ownSessionId != nil {
		body["device_session_id"] = *ownSessionId
		stays = "This computer stays signed in."
	}
	if confirmed, err := person.confirm(cli, "Sign out all other sessions?",
		"Every other session of ur account sessions will be signed out, except hosted proxies. "+stays,
		"Anyone who knows your sign-in details can still sign in again."); err != nil || !confirmed {
		return err
	}
	ended, err := endUrSessions(ctx, person, "/network/revoke-other-sessions", body)
	if err != nil {
		return err
	}
	cli.printf("signed out %d\n", ended.RevokedCount)
	return nil
}

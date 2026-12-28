// ur admin auth-keys: the keys that bring devices in (DESIGN.md §7.8, §12.5; DESIGN-UI.md TM2, TM4; owner decision 1430).
// Whoever holds one signs a device in with it: ur connect --token, a QR code or a device manager's profile.
//
//	ur admin auth-keys [list]                GET /network/auth-keys: an Owner's or Admin's view of every key, and another
//	                                         member's of their own
//	ur admin auth-keys create                POST /network/auth-keys, after a yes on /dev/tty. The key itself is shown
//	                                         once, on the terminal alone, and ur keeps it nowhere. With a role, a name or
//	                                         devices that nobody is asked about: cmd_admin_auth_keys_let_in.go
//	ur admin auth-keys revoke <auth_key_id>  what still lets its devices in ends first, by this device's signature. Then
//	                                         POST /network/auth-key-revoke, after one yes on /dev/tty
//
// All three are the person's own sign-in on the terminal (person_sign_in.go): the server lets ur's one-command token make
// a key, and neither list nor end one.
//
// The daemon's methods over the names of a team's auth keys (the root's daemon_auth_key_names.go), which the Team page of
// an app that follows this daemon calls, stand here too.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	// what the server takes: 5 minutes to 90 days, and a million uses
	urAuthKeyMinLifetime = 5 * time.Minute
	urAuthKeyMaxLifetime = 90 * 24 * time.Hour
	urAuthKeyMaxUses     = 1000000
	// what one that says nothing gets: a day, for one device
	urAuthKeyDefaultLifetime = 24 * time.Hour
)

var _ = registerUrAdminPart(&urAdminPart{
	word: "auth-keys",
	usage: []string{
		"  ur admin auth-keys [list] [--network=<net>]",
		"  ur admin auth-keys create [--expires=<duration>] [--uses=<uses>] [--ephemeral] [--name=<name>] [--role=<role> | --tag=<tag>] [--pre-approved] [--network=<net>]",
		"  ur admin auth-keys revoke <auth_key_id> [--network=<net>]",
	},
	run: runUrAdminAuthKeys,
})

// A key as the server lists it, which is never the key itself.
type urAuthKey struct {
	AuthKeyId   sidecar.Id `json:"auth_key_id"`
	Tags        []string   `json:"tags"`
	CreateTime  time.Time  `json:"create_time"`
	ExpireTime  time.Time  `json:"expire_time"`
	Uses        int        `json:"uses"`
	MaxUses     int        `json:"max_uses"`
	Ephemeral   bool       `json:"ephemeral"`
	PreApproved bool       `json:"pre_approved"`
}

func (self *urAuthKey) line() string {
	line := fmt.Sprintf("%s  made %s  ends %s  used %d of %d", self.AuthKeyId, urAdminTeamDay(self.CreateTime), urAdminTeamDay(self.ExpireTime), self.Uses, self.MaxUses)
	if self.Ephemeral {
		line += "  temporary devices"
	}
	if self.PreApproved {
		line += "  approved beforehand"
	}
	if 0 < len(self.Tags) {
		line += fmt.Sprintf("  %d tags", len(self.Tags))
	}
	return line
}

func readUrAuthKeys(ctx context.Context, person *urPersonSignIn) ([]*urAuthKey, error) {
	list := &struct {
		AuthKeys []*urAuthKey `json:"auth_keys"`
	}{}
	if err := person.send(ctx, http.MethodGet, "/network/auth-keys", nil, list); err != nil {
		return nil, err
	}
	keys := []*urAuthKey{}
	for _, key := range list.AuthKeys {
		if key != nil {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func runUrAdminAuthKeys(ctx context.Context, cli *urCli, options docopt.Opts) error {
	why := "Sign in to see the keys that bring devices in."
	var run func(person *urPersonSignIn) error
	switch {
	case urOptionBool(options, "create"):
		asked := &urAuthKeyAsked{lifetime: urAuthKeyDefaultLifetime, uses: 1}
		if text := urOptionString(options, "--expires"); text != "" {
			given, ok := parseUrAclDuration(text)
			if !ok || given < urAuthKeyMinLifetime || urAuthKeyMaxLifetime < given {
				return errors.New("--expires takes 5m to 90d, such as 30m, 12h or 7d")
			}
			asked.lifetime = given
		}
		if text := urOptionString(options, "--uses"); text != "" {
			given, err := strconv.Atoi(text)
			if err != nil || given < 1 || urAuthKeyMaxUses < given {
				return fmt.Errorf("--uses takes 1 to %d", urAuthKeyMaxUses)
			}
			asked.uses = given
		}
		if err := asked.read(options); err != nil {
			return err
		}
		why = "Sign in to make a key that brings devices in."
		run = func(person *urPersonSignIn) error {
			return createUrAuthKey(ctx, cli, person, asked)
		}
	case urOptionBool(options, "revoke"):
		authKeyId, err := sidecar.ParseId(urOptionString(options, "<auth_key_id>"))
		if err != nil {
			return errors.New("a key is named by its auth_key_id, which ur admin auth-keys lists")
		}
		why = "Sign in to end a key that brings devices in."
		run = func(person *urPersonSignIn) error { return revokeUrAuthKey(ctx, cli, person, authKeyId) }
	default:
		run = func(person *urPersonSignIn) error {
			keys, err := readUrAuthKeys(ctx, person)
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				cli.printf("no keys\n")
			}
			known := cli.urAuthKeysKnown(ctx, person.networkId.String(), keys)
			for _, key := range keys {
				cli.printf("%s\n", known.line(key))
			}
			for _, line := range known.otherLines() {
				cli.printf("%s\n", line)
			}
			return nil
		}
	}
	return runUrAsPerson(ctx, cli, why, urOptionString(options, "--network"), run)
}

func createUrAuthKey(ctx context.Context, cli *urCli, person *urPersonSignIn, asked *urAuthKeyAsked) error {
	network := person.networkId.String()
	if err := asked.check(ctx, cli, network); err != nil {
		return err
	}
	devices := "1 device"
	if asked.uses != 1 {
		devices = fmt.Sprintf("up to %d devices", asked.uses)
	}
	lines := append([]string{
		fmt.Sprintf("Whoever has the key can bring %s into %s until %s.", devices, person.name(), time.Now().Add(asked.lifetime).UTC().Format("2006-01-02 15:04 UTC")),
	}, asked.lines()...)
	if asked.ephemeral {
		lines = append(lines, "Temporary devices: they leave when they go offline.")
	}
	if confirmed, err := person.confirm(cli, "Make this key?", lines...); err != nil || !confirmed {
		return err
	}
	body := map[string]any{"duration_seconds": int64(asked.lifetime / time.Second), "max_uses": asked.uses}
	if asked.ephemeral {
		body["ephemeral"] = true
	}
	if asked.shown != "" {
		body["tags"] = []string{hex.EncodeToString(asked.tagId.Bytes())}
	}
	if asked.preApproved {
		body["pre_approved"] = true
	}
	made := &struct {
		AuthKeyId  *sidecar.Id      `json:"auth_key_id"`
		AuthKey    string           `json:"auth_key"`
		ExpireTime *time.Time       `json:"expire_time"`
		Error      *urPersonRefusal `json:"error"`
	}{}
	err := person.send(ctx, http.MethodPost, "/network/auth-keys", body, made)
	var refused *urPersonApiError
	switch {
	case errors.As(err, &refused) && refused.status/100 == 4:
		return fmt.Errorf("no key was made: %w", err)
	case err != nil:
		return fmt.Errorf("the answer didn't come, so a key may have been made that nobody can see again: %w. ur admin auth-keys lists it: end it there and make another", err)
	case made.Error != nil:
		return errors.New("no key was made: " + made.Error.line())
	case made.AuthKeyId == nil || made.AuthKey == "":
		return errors.New("the server didn't answer with the key. ur admin auth-keys lists what was made: end it there and make another")
	}
	var delegationId []byte
	if asked.preApproved {
		expire := time.Now().Add(asked.lifetime)
		if made.ExpireTime != nil {
			expire = *made.ExpireTime
		}
		if made.AuthKey, delegationId, err = asked.approve(ctx, cli, person, *made.AuthKeyId, made.AuthKey, expire); err != nil {
			return err
		}
	}
	if err := person.showOnce(cli, "The key, shown this once. Use it with ur connect --token on the device:", made.AuthKey); err != nil {
		return fmt.Errorf("the key was made and couldn't be shown: end %s with ur admin auth-keys revoke and make another. %w", *made.AuthKeyId, err)
	}
	cli.printf("made %s\n", *made.AuthKeyId)
	if asked.name == "" {
		return nil
	}
	// the key is the person's by now, so what fails here is said, and is no failure of making it
	params := &sidecar.DaemonAuthKeyNameParams{Network: network, AuthKeyId: *made.AuthKeyId, Name: asked.name, DelegationId: hex.EncodeToString(delegationId)}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAuthKeyName, params, true, nil); err != nil {
		fmt.Fprintf(cli.stderr, "The key works and has no name: %v\n", err)
	}
	return nil
}

func revokeUrAuthKey(ctx context.Context, cli *urCli, person *urPersonSignIn, authKeyId sidecar.Id) error {
	keys, err := readUrAuthKeys(ctx, person)
	if err != nil {
		return err
	}
	network := person.networkId.String()
	known, line := cli.urAuthKeysKnown(ctx, network, keys), ""
	for _, key := range keys {
		if key.AuthKeyId == authKeyId {
			line = known.line(key)
		}
	}
	if line == "" {
		return errors.New("no such key among those that you may see. ur admin auth-keys lists them")
	}
	if confirmed, err := person.confirm(cli, "End this key?", line, "It adds no more devices. Devices already added stay."); err != nil || !confirmed {
		return err
	}
	if item := known.standing[authKeyId]; item != nil {
		// first what a copy of the key lets devices in with, which the server can't end
		if err := cli.endUrAuthKeyStatement(ctx, network, item); err != nil {
			return fmt.Errorf("the key still stands, since what lets its devices in couldn't be ended here: %w", err)
		}
	}
	ended := &struct {
		BundleStillAdmits bool             `json:"bundle_still_admits"`
		Note              string           `json:"note"`
		Error             *urPersonRefusal `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/network/auth-key-revoke", map[string]any{"auth_key_id": authKeyId}, ended); err != nil {
		return err
	}
	if ended.Error != nil {
		return errors.New(ended.Error.line())
	}
	cli.printf("ended %s\n", authKeyId)
	if ended.BundleStillAdmits {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(ended.Note))
	}
	return nil
}

// Signs the person in for run, in the network called name where one is given, and out again.
func runUrAsPerson(ctx context.Context, cli *urCli, why string, name string, run func(person *urPersonSignIn) error) error {
	return runUrAsPersonBy(ctx, cli, why, name, true, run)
}

// runUrAsPerson, with ur.io's page among the ways to sign in where page says so.
func runUrAsPersonBy(ctx context.Context, cli *urCli, why string, name string, page bool, run func(person *urPersonSignIn) error) error {
	person, err := signInUrPersonBy(ctx, cli, why, page)
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	if err := person.goTo(ctx, cli, name); err != nil {
		return err
	}
	return run(person)
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminAuthKeyMethods)
}

// The methods of the auth keys' names and statements over target's daemon, each finding its network's Sidecar per call.
func urAdminAuthKeyMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	return append(sidecar.DaemonAuthKeyNameMethods(), sidecar.DaemonAuthKeyApproveMethods(devices.devicesDaemon())...)
}

// ur account api-keys and ur account apps (DESIGN-UI.md A5; DESIGN.md §7.8, owner decision 1430): the keys that a person's
// own programs use, and the sites and applications that their account signs in to. The words are the apps' own.
//
//	ur account api-keys                       GET /account/api-keys
//	ur account api-keys create <name>         POST /account/api-key, after a yes on /dev/tty. The key itself is shown once,
//	                                          on the terminal alone, and ur keeps it nowhere
//	ur account api-keys delete <key_id>       POST /account/api-key/remove, after a yes
//	ur account apps                           GET /oauth/charge-grants, the sites, and GET /oauth/applications
//	ur account apps end <app>                 a site is forgotten, its payment with it (POST /oauth/charge-grant-revoke), or
//	                                          an application's access ends (POST /oauth/application-revoke), after a yes
//	ur account apps end <app> --payment       the site's payment alone

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// An API key as the server lists it, which is never the key itself.
type urAccountApiKey struct {
	Id         sidecar.Id `json:"id"`
	Name       string     `json:"name"`
	CreateTime time.Time  `json:"create_time"`
	Scopes     []string   `json:"scopes"`
	ExpireTime *time.Time `json:"expire_time"`
}

func (self *urAccountApiKey) name() string {
	if name := sidecar.HarnessSanitizeLine(self.Name); name != "" {
		return name
	}
	return "Unnamed key"
}

func (self *urAccountApiKey) line() string {
	line := fmt.Sprintf("%s  %s  made %s", self.Id, self.name(), urAdminTeamDay(self.CreateTime))
	if self.ExpireTime != nil {
		line += "  ends " + urAdminTeamDay(*self.ExpireTime)
	}
	if 0 < len(self.Scopes) {
		line += "  " + sidecar.HarnessSanitizeLine(strings.Join(self.Scopes, ","))
	}
	return line
}

func readUrApiKeys(ctx context.Context, person *urPersonSignIn) ([]*urAccountApiKey, error) {
	list := &struct {
		ApiKeys []*urAccountApiKey `json:"api_keys"`
		Error   *urPersonRefusal   `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodGet, "/account/api-keys", nil, list); err != nil {
		return nil, err
	}
	if list.Error != nil {
		return nil, errors.New(list.Error.line())
	}
	keys := []*urAccountApiKey{}
	for _, key := range list.ApiKeys {
		if key != nil {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func runUrApiKeys(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	keys, err := readUrApiKeys(ctx, person)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		cli.printf("You don't have any API keys.\n")
	}
	for _, key := range keys {
		cli.printf("%s\n", key.line())
	}
	return nil
}

func runUrApiKeyCreate(ctx context.Context, cli *urCli, person *urPersonSignIn, name string, lifetime time.Duration) error {
	if confirmed, err := person.confirm(cli, fmt.Sprintf("Make the API key %s?", sidecar.HarnessSanitizeLine(name)),
		"API keys let your own tools and scripts use your URnetwork account through the API. Anyone with a key has full access to your account until you delete it."); err != nil || !confirmed {
		return err
	}
	body := map[string]any{"name": name}
	if 0 < lifetime {
		body["duration_seconds"] = int64(lifetime / time.Second)
	}
	made := &struct {
		Id         sidecar.Id       `json:"id"`
		ApiKey     string           `json:"api_key"`
		ExpireTime *time.Time       `json:"expire_time"`
		Error      *urPersonRefusal `json:"error"`
	}{}
	const unknown = "we couldn't confirm the API key was created. If a new key appears in ur account api-keys, its secret can't be shown again: delete it and create another"
	err := person.send(ctx, http.MethodPost, "/account/api-key", body, made)
	var refused *urPersonApiError
	switch {
	case errors.As(err, &refused) && refused.status/100 == 4:
		return fmt.Errorf("no key was made: %w", err)
	case err != nil:
		return fmt.Errorf("%s. %w", unknown, err)
	case made.Error != nil:
		return errors.New("no key was made: " + made.Error.line())
	case made.ApiKey == "":
		return errors.New(unknown)
	}
	if err := person.showOnce(cli, "Your new API key. Copy this key now. It won't be shown again, and anyone who has it can use your account.", made.ApiKey); err != nil {
		return fmt.Errorf("the key was made and couldn't be shown: delete %s and create another. %w", made.Id, err)
	}
	cli.printf("made %s\n", made.Id)
	if made.ExpireTime != nil {
		cli.printf("it ends %s\n", urAdminTeamDay(*made.ExpireTime))
	}
	return nil
}

func runUrApiKeyDelete(ctx context.Context, cli *urCli, person *urPersonSignIn, keyId sidecar.Id) error {
	keys, err := readUrApiKeys(ctx, person)
	if err != nil {
		return err
	}
	var key *urAccountApiKey
	for _, listed := range keys {
		if listed.Id == keyId {
			key = listed
		}
	}
	if key == nil {
		return errors.New("no such key: ur account api-keys lists them")
	}
	if confirmed, err := person.confirm(cli, "Delete this API key?", key.line(),
		fmt.Sprintf("%q will stop working right away, and anything using it will lose access.", key.name())); err != nil || !confirmed {
		return err
	}
	deleted := &struct {
		Error *urPersonRefusal `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/account/api-key/remove", map[string]any{"id": keyId}, deleted); err != nil {
		return err
	}
	if deleted.Error != nil {
		return errors.New(deleted.Error.line())
	}
	cli.printf("deleted %s\n", keyId)
	return nil
}

// A site that the person signed in to with URnetwork.
type urAccountSite struct {
	Origin         string     `json:"origin"`
	LastSignInTime *time.Time `json:"last_sign_in_time"`
	Charge         *struct {
		GrantId        sidecar.Id `json:"grant_id"`
		ExpireTime     time.Time  `json:"expire_time"`
		Revoked        bool       `json:"revoked"`
		MonthStart     string     `json:"month_start"`
		MonthByteCount int64      `json:"month_byte_count"`
	} `json:"charge"`
}

// Whether the site can still charge the person's data balance.
func (self *urAccountSite) pays() bool {
	return self.Charge != nil && !self.Charge.Revoked && time.Now().Before(self.Charge.ExpireTime)
}

func (self *urAccountSite) line() string {
	line := sidecar.HarnessSanitizeLine(self.Origin)
	if self.pays() {
		line += "  Paid from your data balance"
	} else {
		line += "  Sign-in only"
	}
	if self.Charge != nil && 0 < self.Charge.MonthByteCount {
		month := self.Charge.MonthStart
		if start, err := time.Parse(time.DateOnly, month); err == nil {
			month = start.Format("January 2006")
		}
		line += fmt.Sprintf("  %.2f GiB of paid data in %s", float64(self.Charge.MonthByteCount)/(1<<30), sidecar.HarnessSanitizeLine(month))
	}
	if self.LastSignInTime != nil {
		line += "  signed in " + urAdminTeamDay(*self.LastSignInTime)
	}
	return line
}

// An application that somebody let into the network at the page of consent.
type urAccountApplication struct {
	ClientId     string      `json:"client_id"`
	ClientName   string      `json:"client_name"`
	Verified     bool        `json:"verified"`
	RedirectHost string      `json:"redirect_host"`
	Scopes       []string    `json:"scopes"`
	ApproveTime  time.Time   `json:"approve_time"`
	UserId       *sidecar.Id `json:"user_id"`
	Email        string      `json:"email"`
	Own          bool        `json:"own"`
}

// The name is the application's own word, so where nobody checked it the address that it answers to is said.
func (self *urAccountApplication) line() string {
	parts := []string{sidecar.HarnessSanitizeLine(self.ClientId)}
	if name := sidecar.HarnessSanitizeLine(self.ClientName); name != "" && name != parts[0] {
		parts = append(parts, name)
	}
	if !self.Verified {
		note := "not verified"
		if host := sidecar.HarnessSanitizeLine(self.RedirectHost); host != "" {
			note += ", " + host
		}
		parts = append(parts, note)
	}
	if 0 < len(self.Scopes) {
		parts = append(parts, sidecar.HarnessSanitizeLine(strings.Join(self.Scopes, ",")))
	}
	parts = append(parts, "approved "+urAdminTeamDay(self.ApproveTime))
	if !self.Own {
		parts = append(parts, "by "+sidecar.HarnessSanitizeLine(self.Email))
	}
	return strings.Join(parts, "  ")
}

func readUrAccountApps(ctx context.Context, person *urPersonSignIn) ([]*urAccountSite, []*urAccountApplication, error) {
	sites := &struct {
		Sites []*urAccountSite `json:"sites"`
	}{}
	if err := person.send(ctx, http.MethodGet, "/oauth/charge-grants", nil, sites); err != nil {
		return nil, nil, err
	}
	applications := &struct {
		Applications []*urAccountApplication `json:"applications"`
	}{}
	if err := person.send(ctx, http.MethodGet, "/oauth/applications", nil, applications); err != nil {
		return nil, nil, err
	}
	for _, site := range sites.Sites {
		if site == nil {
			return nil, nil, errUrPersonNoAnswer
		}
	}
	for _, application := range applications.Applications {
		if application == nil {
			return nil, nil, errUrPersonNoAnswer
		}
	}
	return sites.Sites, applications.Applications, nil
}

func runUrAccountApps(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	sites, applications, err := readUrAccountApps(ctx, person)
	if err != nil {
		return err
	}
	if len(sites) == 0 && len(applications) == 0 {
		cli.printf("No connected apps\n")
	}
	for _, site := range sites {
		cli.printf("%s\n", site.line())
	}
	for _, application := range applications {
		cli.printf("%s\n", application.line())
	}
	return nil
}

// ur account apps end: name is a site's address or an application's client_id, as the list shows them.
func runUrAccountAppEnd(ctx context.Context, cli *urCli, person *urPersonSignIn, name string, paymentAlone bool) error {
	sites, applications, err := readUrAccountApps(ctx, person)
	if err != nil {
		return err
	}
	for _, site := range sites {
		if site.Origin == name || strings.TrimPrefix(site.Origin, "https://") == name {
			return endUrAccountSite(ctx, cli, person, site, paymentAlone)
		}
	}
	for _, application := range applications {
		// another member's is theirs to end, or an admin's in the Team's own pages
		if application.ClientId == name && application.Own {
			if paymentAlone {
				return errors.New("--payment is for a site that your data balance pays for")
			}
			return endUrAccountApplication(ctx, cli, person, application)
		}
	}
	return errors.New("no such site or application of yours: ur account apps lists them")
}

func endUrAccountSite(ctx context.Context, cli *urCli, person *urPersonSignIn, site *urAccountSite, paymentAlone bool) error {
	question, effect := "Forget this site?", "Remove the saved sign-in and all data payment authorizations for this site."
	body := map[string]any{"origin": site.Origin}
	if paymentAlone {
		if !site.pays() {
			return errors.New("your data balance pays for nothing at this site")
		}
		question, effect = "Revoke the data payment?", "Stop this payment authorization and keep the saved sign-in for this site."
		body = map[string]any{"grant_id": site.Charge.GrantId}
	}
	if confirmed, err := person.confirm(cli, question, site.line(), effect); err != nil || !confirmed {
		return err
	}
	ended := &struct {
		Forgotten bool             `json:"forgotten"`
		Error     *urPersonRefusal `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/oauth/charge-grant-revoke", body, ended); err != nil {
		return fmt.Errorf("couldn't confirm the change: %w. ur account apps shows how it is", err)
	}
	if ended.Error != nil {
		return errors.New(ended.Error.line())
	}
	if paymentAlone {
		cli.printf("your data balance no longer pays for %s\n", sidecar.HarnessSanitizeLine(site.Origin))
		return nil
	}
	cli.printf("forgot %s\n", sidecar.HarnessSanitizeLine(site.Origin))
	return nil
}

func endUrAccountApplication(ctx context.Context, cli *urCli, person *urPersonSignIn, application *urAccountApplication) error {
	if confirmed, err := person.confirm(cli, "End this application's access?", application.line(),
		"It can't get into your network any more until you let it in again."); err != nil || !confirmed {
		return err
	}
	ended := &struct {
		Remains *struct {
			Resources []*struct {
				Resource  string    `json:"resource"`
				UntilTime time.Time `json:"until_time"`
			} `json:"resources"`
			McpEnclave bool `json:"mcp_enclave"`
		} `json:"remains"`
		Error *urPersonRefusal `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/oauth/application-revoke", map[string]any{"client_id": application.ClientId}, ended); err != nil {
		return fmt.Errorf("couldn't confirm the change: %w. ur account apps shows how it is", err)
	}
	if ended.Error != nil {
		return errors.New(ended.Error.line())
	}
	cli.printf("ended %s\n", sidecar.HarnessSanitizeLine(application.ClientId))
	if ended.Remains == nil {
		return nil
	}
	for _, left := range ended.Remains.Resources {
		if left != nil {
			cli.printf("what it already has for %s works until %s\n", sidecar.HarnessSanitizeLine(left.Resource), left.UntilTime.UTC().Format("2006-01-02 15:04 UTC"))
		}
	}
	if ended.Remains.McpEnclave {
		cli.printf("a cloud computer for agents that it may have started runs on, and is billed, until you stop it: ur enclave ls\n")
	}
	return nil
}

//go:build !ios_extension

// A fill reads only login summaries, then the chosen site's credentials.
// Account labels never include another site's URLs, password history, notes,
// mail-derived codes, TOTP seeds or passkey private material.
package sidecar

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"golang.org/x/net/idna"
)

// An exact browser origin, or the user's native-app chooser before it
// verifies delegation on the selected login's own sites.
type MailFillQuery struct {
	Origin string `json:"origin,omitempty"`
	RpId   string `json:"rp_id,omitempty"`
	App    bool   `json:"app,omitempty"`
	Max    int    `json:"max"`
}

// One live login the person may choose. The native-app chooser gets
// canonical origins only, never URL paths, fragments or query strings.
type MailFillLogin struct {
	EntryId      Id       `json:"entry_id"`
	Title        string   `json:"title"`
	Username     string   `json:"username"`
	Urls         []string `json:"urls"`
	HasPassword  bool     `json:"has_password"`
	HasTotp      bool     `json:"has_totp"`
	RpId         string   `json:"rp_id,omitempty"`
	CredentialId string   `json:"credential_id,omitempty"`
}

// More means that the result or scan stopped at a configured bound.
type MailFillLogins struct {
	Logins []*MailFillLogin `json:"logins"`
	More   bool             `json:"more"`
}

// A selected credential is checked against this exact origin again.
type MailFillSelection struct {
	EntryId Id     `json:"entry_id"`
	Origin  string `json:"origin"`
	Code    bool   `json:"code,omitempty"`
}

// The selected login's password or its current one-time code, never both.
type MailFillCredential struct {
	EntryId  Id               `json:"entry_id"`
	Origin   string           `json:"origin"`
	Username string           `json:"username,omitempty"`
	Password string           `json:"password,omitempty"`
	Code     *MailOneTimeCode `json:"code,omitempty"`
}

// Browser origins are HTTPS on the default port. A stored bare host
// denotes HTTPS. A sibling, parent, child, textual suffix or other port
// never matches. Normalize IDNs and one trailing root dot before comparing.
func mailFillOrigin(value string, stored bool) string {
	if stored {
		value = strings.TrimSpace(value)
		if !strings.Contains(value, "://") {
			value = "https://" + value
		}
	}
	if strings.Contains(value, "\\") || !stored && strings.ContainsAny(value, "#?") {
		return ""
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || !stored && (u.RawPath != "" || u.Path != "" && u.Path != "/") {
		return ""
	}
	if strings.Contains(u.Host, ":") && u.Port() != "443" {
		return ""
	}
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(u.Hostname(), "."))
	if err != nil || strings.HasSuffix(host, ".") {
		return ""
	}
	host = strings.ToLower(host)
	if _, ok := mailRegistrableDomain(host); !ok {
		return ""
	}
	return "https://" + host
}

// Reject broad or ambiguous searches before opening the local or paired vault.
func (self *MailFillQuery) valid(settings *MailVaultSettings) bool {
	if self == nil || settings == nil || self.Max <= 0 || self.Max > settings.FillMaxCount {
		return false
	}
	switch {
	case self.App:
		return self.Origin == "" && self.RpId == ""
	case self.RpId != "":
		return self.Origin == "" && mailPasskeyCheckRpId(self.RpId) == nil
	default:
		return mailFillOrigin(self.Origin, false) != ""
	}
}

// Return only matching, unique canonical origins. A passkey can also be
// discovered on its own RP, but a password only belongs to a saved origin.
func mailFillSites(entry *protocol.VaultEntry, origin string, limit int) []string {
	var sites []string
	for _, value := range entry.GetUrls() {
		site := mailFillOrigin(value, true)
		if site == "" || origin != "" && site != origin || slices.Contains(sites, site) {
			continue
		}
		sites = append(sites, site)
		if len(sites) >= limit {
			break
		}
	}
	return sites
}

// Read one entry at a time under the mailbox owner's current consent and
// erasures. An incomplete scan never describes the result as exhaustive.
func (self *MailVault) fillLogins(ctx context.Context, query *MailFillQuery) (*MailFillLogins, error) {
	if !query.valid(self.settings) || self.settings.FillScanMaxCount <= 0 || self.settings.FillSiteMaxCount <= 0 {
		return nil, ErrMailClientInvalid
	}
	if err := self.consented(); err != nil {
		return nil, err
	}
	erased, err := self.refreshErasures(ctx)
	if err != nil {
		return nil, err
	}
	ids, err := self.listEntryIds(ctx)
	if err != nil {
		return nil, err
	}
	origin := mailFillOrigin(query.Origin, false)
	answer := &MailFillLogins{Logins: []*MailFillLogin{}}
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i >= self.settings.FillScanMaxCount {
			answer.More = true
			break
		}
		if _, ok := erased[MailVaultPath(id)]; ok {
			continue
		}
		entry, _, err := self.readEntry(ctx, id)
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrMailVaultEntryInvalid) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE {
			continue
		}
		var sites []string
		if query.RpId != "" {
			if entry.GetPasskey().GetRpId() != query.RpId || !mailPasskeySiteHolds(entry, query.RpId) {
				continue
			}
			sites = []string{"https://" + query.RpId}
		} else {
			sites = mailFillSites(entry, origin, self.settings.FillSiteMaxCount)
		}
		if len(sites) == 0 {
			continue
		}
		if len(answer.Logins) >= query.Max {
			answer.More = true
			break
		}
		login := &MailFillLogin{
			EntryId: id, Title: entry.GetTitle(), Username: entry.GetUsername(), Urls: sites,
			HasPassword: query.RpId == "" && entry.GetPassword() != "",
			HasTotp:     query.RpId == "" && len(entry.GetTotp().GetSecret()) != 0,
		}
		if passkey := entry.GetPasskey(); passkey != nil && query.RpId != "" {
			login.RpId = passkey.GetRpId()
			login.CredentialId = base64.RawURLEncoding.EncodeToString(passkey.GetCredentialId())
		}
		answer.Logins = append(answer.Logins, login)
	}
	if err := self.consented(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return answer, nil
}

// Verify the chosen login's current site immediately before releasing a
// password or a single code. A changed or burned login refuses the request.
func (self *MailVault) fillCredential(ctx context.Context, request *MailFillSelection) (*MailFillCredential, error) {
	if request == nil || request.EntryId == (Id{}) || mailFillOrigin(request.Origin, false) == "" || self.settings.FillSiteMaxCount <= 0 {
		return nil, ErrMailClientInvalid
	}
	origin := mailFillOrigin(request.Origin, false)
	entry, err := self.VaultEntry(ctx, request.EntryId)
	if err != nil {
		return nil, err
	}
	if entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE || len(mailFillSites(entry, origin, self.settings.FillSiteMaxCount)) == 0 {
		return nil, ErrMailVaultEntryAbsent
	}
	answer := &MailFillCredential{EntryId: request.EntryId, Origin: origin}
	if request.Code {
		totp := entry.GetTotp()
		if len(totp.GetSecret()) == 0 {
			return nil, ErrMailVaultEntryAbsent
		}
		code, until, err := MailTotpCode(totp, self.clock.Now())
		if err != nil {
			return nil, err
		}
		answer.Code = &MailOneTimeCode{Source: MailOneTimeCodeTotp, EntryId: request.EntryId, Code: code, Time: until.Add(-time.Duration(totp.GetPeriod()) * time.Second), Until: until}
	} else {
		answer.Username = entry.GetUsername()
		answer.Password = entry.GetPassword()
	}
	if err := self.consented(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return answer, nil
}

// The paired receiver answers without adding a credential, code or origin
// to the read cache. A disconnected receiver cannot supply a stale result.
func (self *mailRemoteCall) fillRequest(ctx context.Context, call string, request, answer any) error {
	if err := self.awayError(); err != nil {
		return err
	}
	data, err := mailRemoteJson(request)
	if err != nil {
		return err
	}
	reply, err := self.send(ctx, call, data)
	if err != nil {
		return err
	}
	return mailRemoteReplyInto(reply, answer)
}

// The one-site chooser through the owner's own vault or paired receiver.
func (self *MailClient) FillLogins(ctx context.Context, query *MailFillQuery) (*MailFillLogins, error) {
	if !query.valid(self.settings.Vault) {
		return nil, ErrMailClientInvalid
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	if remote != nil {
		result := &MailFillLogins{}
		if err := remote.fillRequest(ctx, MailRemoteCallFillLogins, query, result); err != nil {
			return nil, err
		}
		if result.Logins == nil || len(result.Logins) > query.Max {
			return nil, ErrMailRemoteRefused
		}
		for _, login := range result.Logins {
			if login == nil || login.EntryId == (Id{}) || len(login.Urls) == 0 || len(login.Urls) > self.settings.Vault.FillSiteMaxCount {
				return nil, ErrMailRemoteRefused
			}
			if login.RpId != query.RpId || (query.RpId == "") != (login.CredentialId == "") {
				return nil, ErrMailRemoteRefused
			}
			if query.RpId != "" {
				raw, err := base64.RawURLEncoding.Strict().DecodeString(login.CredentialId)
				if err != nil || len(raw) != len(Id{}) || login.HasPassword || login.HasTotp {
					return nil, ErrMailRemoteRefused
				}
			}
			for _, site := range login.Urls {
				if site == "" || mailFillOrigin(site, false) != site || query.RpId != "" && site != "https://"+query.RpId ||
					query.Origin != "" && site != mailFillOrigin(query.Origin, false) {
					return nil, ErrMailRemoteRefused
				}
			}
		}
		return result, nil
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.fillLogins(ctx, query)
}

// One selected credential, checked against the same origin on both devices.
func (self *MailClient) FillCredential(ctx context.Context, request *MailFillSelection) (*MailFillCredential, error) {
	if request == nil || request.EntryId == (Id{}) || mailFillOrigin(request.Origin, false) == "" {
		return nil, ErrMailClientInvalid
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	if remote != nil {
		result := &MailFillCredential{}
		if err := remote.fillRequest(ctx, MailRemoteCallFillCredential, request, result); err != nil {
			return nil, err
		}
		if result.EntryId != request.EntryId || result.Origin != mailFillOrigin(request.Origin, false) ||
			(result.Code != nil) != request.Code || request.Code && (result.Password != "" || result.Username != "" ||
			result.Code.EntryId != request.EntryId || result.Code.Source != MailOneTimeCodeTotp || result.Code.Code == "" ||
			!result.Code.Time.Before(result.Code.Until)) {
			return nil, ErrMailRemoteRefused
		}
		return result, nil
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.fillCredential(ctx, request)
}

//go:build !ios_extension

// A fill reads only login summaries, then the chosen site's credentials.
// Account labels never include another site's URLs, password history, notes,
// mail-derived codes, TOTP seeds or passkey private material.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/fill"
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
	// Only logins that hold a one-time code, for a form that asks for nothing else.
	WithCode bool `json:"with_code,omitempty"`
	// What the person typed: a login matches when its title, username or a site it is listed with holds every word.
	Query string `json:"query,omitempty"`
	// Where an earlier answer to the same question stopped (MailFillLogins.Cursor). Empty starts over.
	Cursor string `json:"cursor,omitempty"`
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

// One page of matches, by title within the page. More means that it stopped at a bound, and Cursor asks for what
// follows. A page can hold no login and still have more after it: the bound can be the scan's.
type MailFillLogins struct {
	Logins []*MailFillLogin `json:"logins"`
	More   bool             `json:"more"`
	Cursor string           `json:"cursor,omitempty"`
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
		return fill.StoredOrigin(value)
	}
	return fill.Origin(value)
}

// Reject broad or ambiguous searches before opening the local or paired vault.
func (self *MailFillQuery) valid(settings *MailVaultSettings) bool {
	if self == nil || settings == nil || self.Max <= 0 || self.Max > settings.FillMaxCount || len(self.Query) > settings.FillQueryMaxByteCount ||
		!utf8.ValidString(self.Query) || self.WithCode && self.RpId != "" {
		return false
	}
	if self.Cursor != "" {
		if _, ok := parseMailVaultEntryName(self.Cursor); !ok {
			return false
		}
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

// The words a person typed, for mailFillMatches.
func mailFillWords(query string) []string {
	return strings.Fields(strings.ToLower(query))
}

// Whether each word is in the title, the username or a host of sites, in any case. No words match everything. Another
// site of the login's is never searched, so a query cannot probe for one.
func mailFillMatches(words []string, entry *protocol.VaultEntry, sites []string) bool {
	if len(words) == 0 {
		return true
	}
	texts := []string{strings.ToLower(entry.GetTitle()), strings.ToLower(entry.GetUsername())}
	for _, site := range sites {
		host := strings.TrimPrefix(site, "https://")
		texts = append(texts, host)
		if name, err := idna.Display.ToUnicode(host); err == nil && name != host {
			texts = append(texts, name)
		}
	}
	for _, word := range words {
		if !slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, word) }) {
			return false
		}
	}
	return true
}

// Where a scan goes on after cursor: ids is in the vault's order, by shard and then name, and the entry the cursor
// names may be gone since.
func mailFillAfter(ids []Id, cursor string) []Id {
	if cursor == "" {
		return ids
	}
	at, found := slices.BinarySearchFunc(ids, cursor, func(id Id, cursor string) int {
		name := mailBinaryName(id[:])
		return cmp.Or(cmp.Compare(MailShard(name), MailShard(cursor)), cmp.Compare(name, cursor))
	})
	if found {
		at += 1
	}
	return ids[at:]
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
	words := mailFillWords(query.Query)
	ids = mailFillAfter(ids, query.Cursor)
	answer := &MailFillLogins{Logins: []*MailFillLogin{}}
	// a page that stops before ids[i] goes on after ids[i-1]
	stop := func(i int) {
		answer.More = true
		answer.Cursor = mailBinaryName(ids[i-1][:])
	}
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i >= self.settings.FillScanMaxCount {
			stop(i)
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
		if entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE || entry.GetTrashed() != 0 {
			continue
		}
		var sites []string
		if query.RpId != "" {
			if entry.GetPasskey().GetRpId() != query.RpId || !mailPasskeySiteHolds(entry, query.RpId) {
				continue
			}
			if err := self.checkPasskeySite(ctx, entry, query.RpId); errors.Is(err, ErrMailFillUnchecked) {
				return nil, err
			} else if err != nil {
				continue
			}
			sites = []string{"https://" + query.RpId}
		} else {
			unchecked := false
			sites, unchecked = self.fillSites(ctx, entry, origin)
			if unchecked && origin != "" && (!query.WithCode || len(entry.GetTotp().GetSecret()) != 0) {
				// the page has a login here that may be for another network's site by now: its sheet can't say there is none
				return nil, ErrMailFillUnchecked
			}
		}
		if len(sites) == 0 || query.WithCode && len(entry.GetTotp().GetSecret()) == 0 || !mailFillMatches(words, entry, sites) {
			continue
		}
		if len(answer.Logins) >= query.Max {
			stop(i)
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
	slices.SortStableFunc(answer.Logins, func(a *MailFillLogin, b *MailFillLogin) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), cmp.Compare(a.Username, b.Username))
	})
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
	if entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE {
		return nil, ErrMailVaultEntryAbsent
	}
	if sites, unchecked := self.fillSites(ctx, entry, origin); unchecked {
		return nil, ErrMailFillUnchecked
	} else if len(sites) == 0 {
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
		if result.Logins == nil || len(result.Logins) > query.Max || result.More != (result.Cursor != "") {
			return nil, ErrMailRemoteRefused
		}
		if result.More {
			// a cursor that does not move on would list the same page for ever
			if _, ok := parseMailVaultEntryName(result.Cursor); !ok || result.Cursor == query.Cursor {
				return nil, ErrMailRemoteRefused
			}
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

// The key of this process's marks, made at the first use.
type mailFillMark struct {
	once sync.Once
	key  [sha256.Size]byte
}

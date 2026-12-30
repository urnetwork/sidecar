//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// What a computer keeps about the outside assistants it serves (owner decisions 1596 and 1597): whether its person turned
// that on, and each assistant they let in, with the sign-in it holds. One sealed file in the device's own store, replaced
// whole, that no other device and no server reads.
//
//	tokens    made here from 32 random bytes, given to the assistant once and kept as their SHA-256 alone. An access token
//	          lasts AccessTokenTimeout; a refresh token is good for one use, which gives the next one
//	reuse     a refresh token that comes a second time was copied, or its answer was lost. It is answered again only within
//	          RefreshRepeatTimeout and while nobody used what it gave; any other time everything of that assistant ends
//	end       a row is over at its end, and with it every token of it
//	unread    a file that doesn't read is no permission: the computer then serves nobody, and says so
//
// The caller holds the lock.

package sidecar

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	assistantBookFileName   = "assistants.json"
	assistantBookByteCount  = 1 << 20
	assistantAccessPrefix   = "ura_"
	assistantRefreshPrefix  = "urr_"
	assistantTokenByteCount = 32
)

var (
	ErrAssistantBookInvalid = errors.New("assistants: what this computer keeps about its assistants can't be read")
	// The token stands for nothing here: unknown, over, or taken back.
	ErrAssistantToken = errors.New("assistants: this sign-in is over")
	ErrAssistantCount = errors.New("assistants: this computer has as many assistants as it can hold; remove one first")
)

// An access token that was given out.
type assistantAccessToken struct {
	Sha256 string `json:"sha256"`
	EndMs  int64  `json:"end_ms"`
}

// One assistant that the person let in.
type assistantGrant struct {
	// The person's yes, whose cancel ends it from any device.
	ApprovalId Id            `json:"approval_id"`
	Use        *AssistantUse `json:"use"`
	StartMs    int64         `json:"start_ms"`
	EndMs      int64         `json:"end_ms"`
	// The client that asked, and nobody else, takes the tokens.
	ClientId string                 `json:"client_id"`
	Access   []assistantAccessToken `json:"access,omitempty"`
	Refresh  string                 `json:"refresh_sha256,omitempty"`
	// The refresh token that gave the present one, and when; empty once the present one or its access token was used.
	Before   string `json:"before_sha256,omitempty"`
	BeforeMs int64  `json:"before_ms,omitempty"`
}

// The book's sealed file as it is encoded: whether this computer serves assistants, since when, and the sign-ins it holds.
type assistantBookFile struct {
	On bool `json:"on"`
	// When the person turned it on.
	OnMs int64 `json:"on_ms,omitempty"`
	// Signs the ids of clients and the forms of the browser page. A new one each time the person turns it on.
	Key    []byte            `json:"key,omitempty"`
	Grants []*assistantGrant `json:"grants,omitempty"`
}

// The assistants a computer has let in, read from its sealed file on first use and written back whole after each change.
type assistantBook struct {
	settings *AssistantServerSettings
	store    func() (SidecarStore, error)
	random   io.Reader

	loaded bool
	file   assistantBookFile
}

// Reads the file once. An error leaves the book as it was, and it is tried again.
func (self *assistantBook) load() error {
	if self.loaded {
		return nil
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	reader, err := store.Open(assistantBookFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		self.file, self.loaded = assistantBookFile{}, true
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, assistantBookByteCount+1))
	if err != nil {
		return err
	}
	file := assistantBookFile{}
	if assistantBookByteCount < len(content) || json.Unmarshal(content, &file) != nil || file.On && len(file.Key) != sha256.Size {
		return ErrAssistantBookInvalid
	}
	for _, grant := range file.Grants {
		if grant == nil || grant.ApprovalId == (Id{}) || grant.ClientId == "" || grant.Use.check(self.settings.Use) != nil || grant.EndMs != assistantUseEnd(grant.Use, grant.StartMs) {
			return ErrAssistantBookInvalid
		}
	}
	self.file, self.loaded = file, true
	return nil
}

// Changes the file, on disk first: what isn't kept didn't happen. change works on a copy.
func (self *assistantBook) change(change func(file *assistantBookFile) error) error {
	if err := self.load(); err != nil {
		return err
	}
	encoded, err := json.Marshal(&self.file)
	if err != nil {
		return err
	}
	next := assistantBookFile{}
	if err := json.Unmarshal(encoded, &next); err != nil {
		return err
	}
	if err := change(&next); err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(assistantBookFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(&next); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.file = next
	return nil
}

// Random text under prefix, and what is kept of it.
func (self *assistantBook) token(prefix string) (token string, kept string, err error) {
	random := make([]byte, assistantTokenByteCount)
	if _, err := io.ReadFull(self.random, random); err != nil {
		return "", "", err
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(random)
	return token, assistantTokenSha256(token), nil
}

// The hash under which a token is kept and looked up, so that the token itself is never stored.
func assistantTokenSha256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// value under the book's key, so that only this computer can have made it. purpose keeps one use from another.
func (self *assistantBook) seal(purpose string, value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(encoded) + "." + base64.RawURLEncoding.EncodeToString(self.mac(purpose, encoded)), nil
}

// A tag over the bytes under the book's key, bound to its purpose so that a tag made for one use doesn't pass for another.
func (self *assistantBook) mac(purpose string, encoded []byte) []byte {
	mac := hmac.New(sha256.New, self.file.Key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write(encoded)
	return mac.Sum(nil)
}

// Reads what seal made for purpose.
func (self *assistantBook) unseal(purpose string, sealed string, value any) bool {
	text, macText, ok := strings.Cut(sealed, ".")
	if !ok || len(self.file.Key) != sha256.Size {
		return false
	}
	encoded, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return false
	}
	mac, err := base64.RawURLEncoding.DecodeString(macText)
	return err == nil && hmac.Equal(mac, self.mac(purpose, encoded)) && json.Unmarshal(encoded, value) == nil
}

// What the token endpoint answers.
type assistantTokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// Gives grant its next tokens and puts what is kept of them on it.
func (self *assistantBook) issue(grant *assistantGrant, now time.Time) (*assistantTokens, error) {
	access, accessKept, err := self.token(assistantAccessPrefix)
	if err != nil {
		return nil, err
	}
	refresh, refreshKept, err := self.token(assistantRefreshPrefix)
	if err != nil {
		return nil, err
	}
	nowMs := now.UnixMilli()
	endMs := min(now.Add(self.settings.AccessTokenTimeout).UnixMilli(), grant.EndMs)
	if endMs <= nowMs {
		return nil, ErrAssistantToken
	}
	grant.Access = slices.DeleteFunc(grant.Access, func(token assistantAccessToken) bool { return token.EndMs <= nowMs })
	grant.Access = append(grant.Access, assistantAccessToken{Sha256: accessKept, EndMs: endMs})
	if over := len(grant.Access) - self.settings.AccessTokenCount; 0 < over {
		grant.Access = grant.Access[over:]
	}
	grant.Refresh = refreshKept
	return &assistantTokens{AccessToken: access, TokenType: "Bearer", ExpiresIn: (endMs - nowMs) / 1000, RefreshToken: refresh, Scope: grant.Use.scope()}, nil
}

// The first tokens of the assistant that approvalId let in.
func (self *assistantBook) first(approvalId Id, clientId string, now time.Time) (*assistantTokens, error) {
	var tokens *assistantTokens
	err := self.change(func(file *assistantBookFile) (err error) {
		grant := file.grant(func(grant *assistantGrant) bool { return grant.ApprovalId == approvalId && grant.ClientId == clientId }, now)
		if grant == nil || grant.Refresh != "" {
			return ErrAssistantToken
		}
		tokens, err = self.issue(grant, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

// The next tokens for a refresh token. ended is the assistant whose refresh token came again after it was used: the caller
// ends it.
func (self *assistantBook) refresh(refreshToken string, clientId string, now time.Time) (tokens *assistantTokens, ended *assistantGrant, err error) {
	if err := self.load(); err != nil {
		return nil, nil, err
	}
	kept := assistantTokenSha256(refreshToken)
	held := self.file.grant(func(grant *assistantGrant) bool {
		return grant.ClientId == clientId && (grant.Refresh == kept || grant.Before == kept)
	}, now)
	if held == nil {
		return nil, nil, ErrAssistantToken
	}
	if held.Refresh != kept && held.BeforeMs+self.settings.RefreshRepeatTimeout.Milliseconds() < now.UnixMilli() {
		return nil, held, ErrAssistantToken
	}
	err = self.change(func(file *assistantBookFile) (err error) {
		grant := file.grant(func(grant *assistantGrant) bool { return grant.ApprovalId == held.ApprovalId }, now)
		if grant.Refresh == kept {
			grant.Before, grant.BeforeMs = kept, now.UnixMilli()
		} else if 0 < len(grant.Access) {
			// the answer that was lost gave this one, which nobody has
			grant.Access = grant.Access[:len(grant.Access)-1]
		}
		tokens, err = self.issue(grant, now)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return tokens, nil, nil
}

// The assistant that an access token stands for, an error for none.
func (self *assistantBook) access(accessToken string, now time.Time) (*assistantGrant, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	kept := assistantTokenSha256(accessToken)
	nowMs := now.UnixMilli()
	index := -1
	grant := self.file.grant(func(grant *assistantGrant) bool {
		index = slices.IndexFunc(grant.Access, func(token assistantAccessToken) bool { return token.Sha256 == kept && nowMs < token.EndMs })
		return 0 <= index
	}, now)
	if grant == nil {
		return nil, ErrAssistantToken
	}
	if grant.Before != "" && grant.BeforeMs != 0 && index == len(grant.Access)-1 {
		// the answer arrived, so the refresh token before it has had its use. Where that can't be kept it stays as it is,
		// and is over with its time
		_ = self.change(func(file *assistantBookFile) error {
			file.grant(func(other *assistantGrant) bool { return other.ApprovalId == grant.ApprovalId }, now).BeforeMs = 0
			return nil
		})
	}
	return grant, nil
}

// The first grant that stands at now and holds.
func (self *assistantBookFile) grant(holds func(grant *assistantGrant) bool, now time.Time) *assistantGrant {
	for _, grant := range self.Grants {
		if now.UnixMilli() < grant.EndMs && holds(grant) {
			return grant
		}
	}
	return nil
}

// The rights as OAuth names them.
func (self *AssistantUse) scope() string {
	words := []string{}
	for _, area := range self.Areas {
		words = append(words, string(area))
	}
	if self.Change {
		words = append(words, assistantScopeChange)
	}
	return strings.Join(words, " ")
}

// The scope beside the areas: it may also change things.
const assistantScopeChange = "change"

//go:build !ios_extension && !sidecar_http

// A person's SSH key for outside git hosts as it is kept (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision
// 1147): one key for all of their devices, in an owner-bound secret repo of its own, sealed again to each of those
// devices as a connection's tokens are (oauth_seal.go). A device that joins later gets its copy from one that has it.
//
//	git-key.json  the public half in the clear, the private one sealed, versionless, so no older copy stays
//	repo's id     names the key in a repository's row, and stays when the person makes a new one in its place
//	enclaves      none: a person's cloud computer gets no copy
//	ur.io         its Worker is one of the devices once it stands as one (git_host_page.go)
//	former        the devices that had this key and are the person's no more. Only the host can end that, so the page
//	              says it until a new key stands here

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	gitHostKeyFileName = "git-key.json"
	gitHostKeyFormat   = 1
	// What the sealed value is, which each device's copy names.
	gitHostKeySealPurpose = "git-host-key"
	// The kind testHookSecret names a key by.
	gitHostKeySecretKind = "git_host_key"
	// The most devices kept of those that had a key once: the latest.
	gitHostKeyFormerMaxCount = 64
)

// A key's record that doesn't hold.
var ErrGitHostKeyRecordInvalid = errors.New("git: an SSH key's record can't be read")

// git-key.json. Not safe for concurrent use.
type GitHostKeyRecord struct {
	Format int `json:"format"`
	// What the person calls it; empty for the only one.
	Name string `json:"name,omitempty"`
	// The public half, as an authorized_keys line has it, with nothing behind it.
	Public string `json:"public"`
	// Whether the person brought it, so it may be in use elsewhere too.
	Brought bool `json:"brought,omitempty"`
	// When this key was made or brought, in Unix milliseconds by that device's clock.
	SavedMs int64               `json:"saved_ms"`
	Key     *DeviceSealedSecret `json:"key"`
	// The devices that had this key and lost their copy since, because they are the person's no more.
	FormerSidecarIds []Id `json:"former_sidecar_ids,omitempty"`
}

// Reads a key's record, refusing one that doesn't hold.
func parseGitHostKeyRecord(content []byte, settings *GitHostSettings) (*GitHostKeyRecord, error) {
	record := &GitHostKeyRecord{}
	if err := parseGitHostRow(content, record); err != nil {
		return nil, ErrGitHostKeyRecordInvalid
	}
	if err := record.check(settings); err != nil {
		return nil, err
	}
	return record, nil
}

// Whether the record holds to its form.
func (self *GitHostKeyRecord) check(settings *GitHostSettings) error {
	refuse := func(what string) error { return fmt.Errorf("%w: %s", ErrGitHostKeyRecordInvalid, what) }
	public, err := self.PublicKey()
	switch {
	case self.Format != gitHostKeyFormat:
		return refuse("another format")
	case err != nil || !slices.Contains(gitHostKeyTypeNames(), public.Type()):
		return refuse("a public half of no known kind")
	case !gitHostKeyNameValid(self.Name, settings):
		return refuse("its name")
	case self.Key == nil || self.Key.Purpose != gitHostKeySealPurpose || self.Key.Platform != DeviceSealPlatformAny:
		return refuse("no key, or one sealed for something else")
	case gitHostKeyFormerMaxCount < len(self.FormerSidecarIds):
		return refuse("too many former devices")
	}
	return nil
}

// The public half; an error for a line that is none, or has anything besides.
func (self *GitHostKeyRecord) PublicKey() (ssh.PublicKey, error) {
	public, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(self.Public))
	if err != nil || comment != "" || len(options) != 0 || len(rest) != 0 || gitHostPublicLine(public, "") != self.Public {
		return nil, ErrGitHostKeyRecordInvalid
	}
	return public, nil
}

// Whether name can stand for a key on the page and behind its public half: printable text in one line, or none.
func gitHostKeyNameValid(name string, settings *GitHostSettings) bool {
	return len(name) <= settings.KeyNameByteCount && gitHostTextValid(name)
}

// Whether text is one line that git and a page can hold: no control character, no half of a character, and none of the
// marks git sets a name and an email apart by.
func gitHostTextValid(text string) bool {
	return strings.TrimSpace(text) == text && strings.ToValidUTF8(text, "") == text && !strings.ContainsFunc(text, func(c rune) bool {
		return c < ' ' || 0x7f <= c && c < 0xa0 || c == '<' || c == '>' || 0x200b <= c && c <= 0x200f || 0x2028 <= c && c <= 0x202e || 0x2066 <= c && c <= 0x2069 || c == 0xfeff
	})
}

// See DeviceSealRecord.
func (self *GitHostKeyRecord) SealedSecrets() []*DeviceSealedSecret {
	return []*DeviceSealedSecret{self.Key}
}

// See DeviceSealRecord.
func (self *GitHostKeyRecord) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// See deviceSealFormerRecord.
func (self *GitHostKeyRecord) formerHolder(holder Id) {
	kept := slices.DeleteFunc(slices.Clone(self.FormerSidecarIds), func(standing Id) bool { return standing == holder })
	kept = append(kept, holder)
	self.FormerSidecarIds = kept[max(0, len(kept)-gitHostKeyFormerMaxCount):]
}

// A seal's host that counts no enclave among a person's devices.
type gitHostKeySealHost struct {
	deviceSealHost
}

// See deviceSealHost: a page is one of the person's devices while its Worker may hold these keys (git_host_page.go).
func (self *gitHostKeySealHost) self() (*deviceSealSelf, error) {
	me, err := self.deviceSealHost.self()
	if err != nil || !sidecarEnrolledPageLeg {
		return me, err
	}
	if host, ok := self.deviceSealHost.(*deviceSealSidecarHost); ok && host.sidecar.gitHostPageMember(me) {
		me.Platform = DeviceSealPlatformPage
	}
	return me, nil
}

// See deviceSealHost: an enclave is refused whatever else its admission says.
func (self *gitHostKeySealHost) consented(device Id, memberId Id) (bool, error) {
	enclave, err := self.deviceSealHost.enclave(device)
	if err != nil || enclave {
		return false, err
	}
	return self.deviceSealHost.consented(device, memberId)
}

// base for these keys alone, leaving base as it is. Only the page's own build has a page purpose.
func gitHostKeySealer(base *DeviceSealer) *DeviceSealer {
	if _, scoped := base.host.(*gitHostKeySealHost); scoped {
		return base
	}
	sealer := &DeviceSealer{host: &gitHostKeySealHost{deviceSealHost: base.host}, settings: base.settings, clock: base.clock}
	if sidecarEnrolledPageLeg {
		sealer.pagePurpose = gitHostKeyPagePurpose
	}
	return sealer
}

// Registers git-key.json as a record the keeper keeps the sealed copies of, on the person's own devices alone.
func init() {
	registerDeviceSealRecordKind(&DeviceSealRecordKind{
		FileName: gitHostKeyFileName,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			return parseGitHostKeyRecord(content, DefaultGitHostSettings())
		},
		Scope: gitHostKeySealer,
	})
}

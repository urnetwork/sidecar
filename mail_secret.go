//go:build !ios_extension

// One saved login's secret for a desktop app's person (§15.8, §18.5; owner decision 1102). The apps with their own core
// read the vault themselves; where ur daemon holds it, mail_secret_daemon.go hands over one of these per unlock:
//
//	SecretLogin     what the unlock's prompt names of a login, and which secrets it holds; no secret leaves the call
//	Secret          one field of the login the person was asked about: its password, its one-time code now or its
//	                notes, which rotations write old passwords into. A login whose site, account or address changed
//	                since the prompt is not the one the person allowed, and is refused; mail_passkey.go's ceremonies take
//	                the login the same way
//	RotatePassword  the login's new password, the old one kept in its history and, on a dated line, in its notes, all
//	                in one write, so nothing the login held leaves the core
//
// Each reads the vault afresh. On a daemon paired with a receiver (§15.4) it asks the receiver and keeps no copy: the
// receiver's answer passes the sealed cache by, and with the receiver away there is no answer.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One of a login's secrets.
type MailSecretField string

const (
	MailSecretPassword MailSecretField = "password"
	// The one-time code the login's own one-time auth makes now.
	MailSecretCode MailSecretField = "code"
	// The person's notes, which hold the passwords the login had.
	MailSecretNotes MailSecretField = "notes"
)

var (
	// The login holds nothing in that field.
	ErrMailSecretAbsent = errors.New("mail secret: the login has none")
	// The login is not the one the person was asked about any more.
	ErrMailSecretChanged = errors.New("mail secret: the login changed while the prompt was open")
	// A rotation of a login that is gone, burned or has no password.
	ErrMailSecretNoLogin = errors.New("mail secret: no login with a password to change")
)

const (
	// The most characters of a name in a prompt, so a long one cannot push the rest out of a system's dialog.
	mailSecretNameMaxCount = 80
	// The most characters of the words that date an old password in the notes.
	mailSecretNoteMaxCount = 200
)

// A login as a prompt names it.
type MailSecretLogin struct {
	EntryId Id
	// The site by the person's title for it and the host of its first web address, as far as it has them.
	Site string
	// The user name, else the address the login was made with.
	Account     string
	HasPassword bool
	HasCode     bool
	HasNotes    bool
	// The site its passkey signs in to and the account there, "" for none.
	PasskeySite    string
	PasskeyAccount string

	// every name it goes by as the vault holds them, so a change past the prompt's words is seen too
	names []string
}

// Whether the login has anything in field.
func (self *MailSecretLogin) Holds(field MailSecretField) bool {
	switch field {
	case MailSecretPassword:
		return self.HasPassword
	case MailSecretCode:
		return self.HasCode
	case MailSecretNotes:
		return self.HasNotes
	}
	return false
}

// One secret. Its holder clears Value once it is used.
type MailSecret struct {
	Value []byte
	// When a one-time code stops; zero for the others.
	Until time.Time
}

// What the prompt names of the login at entryId, read afresh.
func (self *MailClient) SecretLogin(ctx context.Context, entryId Id) (*MailSecretLogin, error) {
	entry, err := self.secretEntry(ctx, entryId)
	if err != nil {
		return nil, err
	}
	return mailSecretLoginOf(entryId, entry), nil
}

// The field of login, which must still be what SecretLogin answered.
func (self *MailClient) Secret(ctx context.Context, login *MailSecretLogin, field MailSecretField) (*MailSecret, error) {
	if login == nil {
		return nil, ErrMailClientInvalid
	}
	entry, err := self.secretEntry(ctx, login.EntryId)
	if errors.Is(err, ErrMailVaultEntryAbsent) || errors.Is(err, ErrMailVaultEntryDeleted) {
		return nil, ErrMailSecretChanged
	}
	if err != nil {
		return nil, err
	}
	current := mailSecretLoginOf(login.EntryId, entry)
	if !login.is(entry) {
		return nil, ErrMailSecretChanged
	}
	if !current.Holds(field) {
		return nil, ErrMailSecretAbsent
	}
	secret := &MailSecret{}
	switch field {
	case MailSecretPassword:
		secret.Value = []byte(entry.GetPassword())
	case MailSecretNotes:
		secret.Value = []byte(entry.GetNotes())
	case MailSecretCode:
		code, until, err := MailTotpCode(entry.GetTotp(), self.clock.Now())
		if err != nil {
			return nil, err
		}
		secret.Value, secret.Until = []byte(code), until
	}
	if err := ctx.Err(); err != nil {
		clear(secret.Value)
		return nil, err
	}
	return secret, nil
}

// Sets the password of the login at entryId and keeps the old one in its history and in its notes, after note, the
// line the person's app dates it with. Asking again with the password the login already has changes nothing, so an
// answer that was lost is asked for again.
func (self *MailClient) RotatePassword(ctx context.Context, entryId Id, password string, note string) error {
	if entryId == (Id{}) || password == "" || note == "" || mailSecretNoteMaxCount < utf8.RuneCountInString(note) ||
		strings.ContainsFunc(note, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) }) {
		return ErrMailClientInvalid
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return err
	}
	if remote != nil {
		entry, err := self.secretEntry(ctx, entryId)
		if err != nil {
			return err
		}
		next, err := mailSecretRotated(entry, password, note)
		if err != nil || next == nil {
			return err
		}
		_, err = remote.updateVaultEntry(ctx, &MailVaultEntryUpdate{EntryId: entryId, Password: &next.Password, Notes: &next.Notes})
		return err
	}
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	_, err = vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		next, err := mailSecretRotated(current, password, note)
		if err != nil {
			return nil, err
		}
		if next == nil {
			return current, nil
		}
		return next, nil
	})
	return err
}

// The entry with its new password, and its old one on a line of its notes; nil where it has that password already.
func mailSecretRotated(entry *protocol.VaultEntry, password string, note string) (*protocol.VaultEntry, error) {
	if entry.GetPassword() == password {
		return nil, nil
	}
	if entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE || entry.GetPassword() == "" {
		return nil, ErrMailSecretNoLogin
	}
	next := proto.Clone(entry).(*protocol.VaultEntry)
	if next.Notes != "" && !strings.HasSuffix(next.Notes, "\n") {
		next.Notes += "\n"
	}
	next.Notes += note + " " + entry.GetPassword()
	next.Password = password
	return next, nil
}

// The entry at entryId from this device's vault or its receiver's, past the sealed cache, by a consented device alone.
func (self *MailClient) secretEntry(ctx context.Context, entryId Id) (*protocol.VaultEntry, error) {
	if entryId == (Id{}) {
		return nil, ErrMailClientInvalid
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	entry, err := func() (*protocol.VaultEntry, error) {
		if remote != nil {
			wire := &mailRemoteVaultEntry{}
			if err := remote.fillRequest(ctx, MailRemoteCallVaultEntry, &mailRemoteVaultEntryRequest{EntryId: entryId}, wire); err != nil {
				return nil, err
			}
			defer clear(wire.Entry)
			return wire.entry()
		}
		vault, err := self.Vault()
		if err != nil {
			return nil, err
		}
		return vault.VaultEntry(ctx, entryId)
	}()
	if err != nil {
		return nil, err
	}
	if id, err := IdFromBytes(entry.GetEntryId()); err != nil || id != entryId {
		return nil, fmt.Errorf("%w: another entry", ErrMailVaultEntryInvalid)
	}
	return entry, nil
}

// Whether entry is the login a prompt named still; true of no login, where no prompt named one.
func (self *MailSecretLogin) is(entry *protocol.VaultEntry) bool {
	if self == nil {
		return true
	}
	entryId, err := IdFromBytes(entry.GetEntryId())
	return err == nil && entryId == self.EntryId && slices.Equal(mailSecretLoginOf(entryId, entry).names, self.names)
}

// What a prompt names of entry.
func mailSecretLoginOf(entryId Id, entry *protocol.VaultEntry) *MailSecretLogin {
	login := &MailSecretLogin{
		EntryId:     entryId,
		Site:        mailSecretLine(entry.GetTitle()),
		Account:     mailSecretLine(entry.GetUsername()),
		HasPassword: entry.GetPassword() != "",
		HasCode:     len(entry.GetTotp().GetSecret()) != 0,
		HasNotes:    entry.GetNotes() != "",
		names:       append([]string{entry.GetTitle(), entry.GetUsername(), entry.GetAddress()}, entry.GetUrls()...),
	}
	if sites := mailFillSites(entry, "", 1); len(sites) != 0 {
		host := mailSecretLine(strings.TrimPrefix(sites[0], "https://"))
		if login.Site == "" || login.Site == host {
			login.Site = host
		} else {
			login.Site += " (" + host + ")"
		}
	}
	if login.Account == "" {
		login.Account = mailSecretLine(entry.GetAddress())
	}
	if passkey := entry.GetPasskey(); passkey != nil {
		login.PasskeySite, login.PasskeyAccount = mailSecretLine(passkey.GetRpId()), mailSecretLine(passkey.GetUserName())
		login.names = append(login.names, passkey.GetRpId(), passkey.GetUserName(), string(passkey.GetCredentialId()))
	}
	return login
}

// A name on one line of a prompt: no line break, control or direction mark that would let a name pass for the
// prompt's own words.
func promptLine(name string) string {
	return strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar
	}), " ")
}

// promptLine, and no more than a line of it.
func mailSecretLine(name string) string {
	line := promptLine(name)
	runes := []rune(line)
	if mailSecretNameMaxCount < len(runes) {
		return string(runes[:mailSecretNameMaxCount]) + "…"
	}
	return line
}

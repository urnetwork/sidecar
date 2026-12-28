//go:build !sidecar_http && !ios_extension

// The saved logins of a takeout, only where the person asked for them and unlocked this device for it (owner decision 932):
// Logins/logins.csv with the headers that browsers and password managers import, passwords as they are, and
// "Logins/in trash.csv" for those that the person put there. A passkey's key never leaves, so passkeys are counted.
//
// The entries are read again at the moment they are written, held in memory for that long, and never logged.

package sidecar

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
)

// The saved logins' part of a takeout, with whether the person asked for it and whether this device may give it.
type takeoutLoginsSection struct {
	sidecar *Sidecar
	// they are in the copy
	asked bool
	// this device can't ask for the unlock, so a copy without them says that rather than that nobody asked
	here bool
}

// Says that this section is the logins.
func (self *takeoutLoginsSection) partKind() TakeoutPartKind {
	return TakeoutPartLogins
}

// Visits the CSV files of the saved logins, those in the trash apart, and notes the passkeys that stay behind.
func (self *takeoutLoginsSection) walk(ctx context.Context, walk takeoutWalk) error {
	mail, present, elsewhere, err := self.sidecar.takeoutMail(ctx)
	if err != nil || !present || elsewhere {
		// kept with the mail, where the mail is
		return err
	}
	entries, err := mail.VaultEntries(ctx)
	if err != nil {
		return err
	}
	logins, trashed, passkeys := takeoutLoginRows(entries)
	walk.leave(TakeoutLeftPasskeys, passkeys)
	if len(logins)+len(trashed) == 0 {
		return nil
	}
	if !self.asked {
		left := TakeoutLeftLogins
		if !self.here {
			left = TakeoutLeftLoginsHere
		}
		walk.leave(left, int64(len(logins)+len(trashed)))
		return nil
	}
	if err := walk.visit(takeoutPartReadme(TakeoutPartLogins)); err != nil {
		return err
	}
	for index, table := range []struct {
		name    string
		trash   bool
		entries []*protocol.VaultEntry
	}{{name: "in trash.csv", trash: true, entries: trashed}, {name: "logins.csv", trash: false, entries: logins}} {
		if len(table.entries) == 0 {
			continue
		}
		sum := sha256.New()
		for _, entry := range table.entries {
			fmt.Fprintf(sum, "%x %d\n", entry.GetEntryId(), entry.GetUpdated())
		}
		if err := walk.visit(&takeoutItem{
			key: takeoutKey(TakeoutPartLogins, fmt.Sprint(index+1)), name: takeoutPartFolder(TakeoutPartLogins) + "/" + table.name,
			stamp: fmt.Sprintf("%x", sum.Sum(nil)[:16]), byteCount: int64(200 * len(table.entries)), holds: int64(len(table.entries)), table: true,
			write: func(ctx context.Context, out io.Writer) error {
				entries, err := mail.VaultEntries(ctx)
				if err != nil {
					return err
				}
				logins, trashed, _ := takeoutLoginRows(entries)
				if table.trash {
					logins = trashed
				}
				return takeoutLoginTable(out, logins)
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

// The logins with something to sign in with, those in Trash apart, and how many passkeys there are.
func takeoutLoginRows(entries []*protocol.VaultEntry) (logins []*protocol.VaultEntry, trashed []*protocol.VaultEntry, passkeys int64) {
	for _, entry := range entries {
		if entry.GetPasskey() != nil {
			passkeys += 1
		}
		if entry.GetUsername() == "" && entry.GetPassword() == "" && entry.GetNotes() == "" && entry.GetTotp() == nil {
			continue
		}
		if entry.GetTrashed() != 0 {
			trashed = append(trashed, entry)
		} else {
			logins = append(logins, entry)
		}
	}
	return logins, trashed, passkeys
}

// The table as Chrome's and Firefox's importers and the password managers read it, with what they pass over behind. No field
// is changed for a spreadsheet's sake: a password with a ' before it is another one.
func takeoutLoginTable(out io.Writer, entries []*protocol.VaultEntry) error {
	table := newTakeoutTable(out, "name", "url", "username", "password", "note", "otpauth", "other urls", "address", "earlier passwords")
	for _, entry := range entries {
		urls := entry.GetUrls()
		first, others := "", []string{}
		if 0 < len(urls) {
			first, others = urls[0], urls[1:]
		}
		totp, err := takeoutTotpUri(entry)
		if err != nil {
			return err
		}
		if err := table.write(
			entry.GetTitle(), first, entry.GetUsername(), entry.GetPassword(), entry.GetNotes(), totp, strings.Join(others, "\n"), entry.GetAddress(),
			strings.Join(slices.Clone(entry.GetPasswordHistory()), "\n"),
		); err != nil {
			return err
		}
	}
	return table.flush()
}

// The secret of an entry's one-time codes, as the QR code of a site has it, "" for none.
func takeoutTotpUri(entry *protocol.VaultEntry) (string, error) {
	totp := entry.GetTotp()
	if totp == nil {
		return "", nil
	}
	algorithm := ""
	switch totp.GetAlgorithm() {
	case protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1:
		algorithm = "SHA1"
	case protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA256:
		algorithm = "SHA256"
	case protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA512:
		algorithm = "SHA512"
	default:
		return "", errors.New("a login's one-time codes are of a kind that this version doesn't know")
	}
	label := url.PathEscape(entry.GetTitle())
	if entry.GetUsername() != "" {
		label += ":" + url.PathEscape(entry.GetUsername())
	}
	values := url.Values{
		"secret": {base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(totp.GetSecret())}, "algorithm": {algorithm},
		"digits": {fmt.Sprint(totp.GetDigits())}, "period": {fmt.Sprint(totp.GetPeriod())},
	}
	if entry.GetTitle() != "" {
		values.Set("issuer", entry.GetTitle())
	}
	// a space as %20, which every app reads
	return "otpauth://totp/" + label + "?" + strings.ReplaceAll(values.Encode(), "+", "%20"), nil
}

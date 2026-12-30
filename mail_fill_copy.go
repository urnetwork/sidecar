//go:build !ios_extension && !sidecar_http

// The sealed copy of the logins that Apple's AutoFill extension fills from (§15.8, §18.15; fill/copy.go has the format).
// Secrets leave the vault here, in one way only: sealed to a P-256 key of the device that asked, whose private half stays
// in its chip and does nothing without the person's unlock.
//
//	who      the consented devices of the mailbox's owner, as every read of the vault. A paired phone asks its receiver,
//	         which seals to the phone's key: a passkey's private key goes to a device in no other form
//	what     the live logins that can fill something: title, username, address, sites, password, one-time code, passkey.
//	         No notes, no earlier passwords, no login in Trash or burned, nothing of the mail
//	again    the answer carries a mark of what the copy was made of, keyed by this process. The same mark back, and nothing
//	         is sealed or sent where nothing changed

package sidecar

import (
	"bytes"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

// The most addresses a copy lists, the newest first: more than a person looks through above a keyboard.
const mailFillCopyMaxAddressCount = 1000

// What a copy is made for.
type MailFillCopyArgs struct {
	// The public halves of the device's keys (fill.Keys).
	Keys *fill.Keys
	// The mark of the copy that the device has, nil for none.
	Known []byte
}

// A copy, or the word that the device's own is still right.
type MailFillCopy struct {
	// Nothing changed since Known: Sealed and Identities are nil.
	Unchanged bool
	Mark      []byte
	// fill/copy.go's file, which the device stamps before it keeps it.
	Sealed []byte
	// What the system may suggest before an unlock: no name of an account (fill/identity.go).
	Identities []*fill.Identity
	LoginCount int
	// How many addresses made ahead it holds.
	SpareCount int
	// The vault has more logins than a copy holds.
	More bool
}

// A keyed hash of everything in a fill copy, secrets included, by which a later read tells whether anything changed.
func (self *mailFillMark) of(contents *fill.Copy, keys *fill.Keys) ([]byte, error) {
	self.once.Do(func() { cryptorand.Read(self.key[:]) })
	mac := hmac.New(sha256.New, self.key[:])
	encoder := json.NewEncoder(mac)
	// a copy whose sites were checked again is written again a few times a day, so that the extension can go by it
	checked := contents.Checked / (fill.CheckedMaxAge / 4).Milliseconds()
	for _, value := range []any{keys, contents.Zone, contents.Spares, contents.Addresses, contents.Root, checked} {
		if err := encoder.Encode(value); err != nil {
			return nil, err
		}
	}
	for _, login := range contents.Logins {
		if err := errors.Join(encoder.Encode(login), encoder.Encode(login.Secrets)); err != nil {
			return nil, err
		}
	}
	return mac.Sum(nil), nil
}

// Seals the member's logins for this device's extension.
func (self *MailClient) FillCopy(ctx context.Context, args *MailFillCopyArgs) (*MailFillCopy, error) {
	if args == nil || args.Keys.Check() != nil {
		return nil, ErrMailClientInvalid
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.fillCopy(ctx, args)
	}
	return self.fillCopy(ctx, args, self.sidecarId)
}

// The copy for deviceId, from the vault here.
func (self *MailClient) fillCopy(ctx context.Context, args *MailFillCopyArgs, deviceId Id) (*MailFillCopy, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	logins, err := vault.loginsToFill(ctx)
	if err != nil {
		return nil, err
	}
	contents := &fill.Copy{Made: self.clock.Now().UnixMilli(), Logins: logins}
	root, checkedTime, ok := vault.fillMoved.checked()
	contents.Root = root
	if ok && slices.ContainsFunc(logins, func(login *fill.Login) bool { return login.Below(root) }) {
		contents.Checked = checkedTime.UnixMilli()
	}
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	if row.Root != "" && row.Label != "" {
		contents.Zone = MailZone{Root: strings.TrimSuffix(dnsAsciiLower(row.Root), "."), Net: dnsAsciiLower(row.Label)}.Domain()
		if contents.Spares, err = self.spareLabels(ctx, deviceId); err != nil {
			return nil, err
		}
		if contents.Addresses, err = self.addressesToFill(ctx, row.Root); err != nil {
			return nil, err
		}
	}
	mark, err := self.fillMark.of(contents, args.Keys)
	if err != nil {
		return nil, fmt.Errorf("%w: a login that does not encode", ErrMailVaultEntryInvalid)
	}
	answer := &MailFillCopy{Mark: mark, LoginCount: len(logins), SpareCount: len(contents.Spares)}
	settings := fill.DefaultCopySettings()
	answer.More = settings.MaxLoginCount < len(logins)
	if hmac.Equal(mark, args.Known) {
		answer.Unchanged = true
		return answer, nil
	}
	if answer.Sealed, err = fill.SealCopy(contents, args.Keys, settings); err != nil {
		return nil, err
	}
	answer.Identities = fill.Identities(logins[:min(len(logins), settings.MaxLoginCount)], contents.Zone)
	// asked again after the reads, so that a device whose access ended meanwhile gets nothing
	if err := vault.consented(); err != nil {
		return nil, err
	}
	return answer, ctx.Err()
}

// The logins of the vault that can fill something, with their secrets, the one changed last first. A site whose address came
// to another network since, or may have, is none of a login's (mail_fill_moved.go), nor is a passkey for one.
func (self *MailVault) loginsToFill(ctx context.Context) ([]*fill.Login, error) {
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
	logins := []*fill.Login{}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, ok := erased[MailVaultPath(id)]; ok {
			continue
		}
		entry, _, err := self.readEntry(ctx, id)
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsErased) || errors.Is(err, ErrMailVaultEntryInvalid) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE || entry.GetTrashed() != 0 {
			continue
		}
		origins, _ := self.fillMoved.standing(ctx, fill.Origins(entry.GetUrls(), self.settings.FillSiteMaxCount), time.UnixMilli(int64(entry.GetUpdated())))
		login := mailFillLoginOf(id, entry, origins)
		if login == nil {
			continue
		}
		if login.Passkey != nil && self.checkPasskeySite(ctx, entry, login.Passkey.RpId) != nil {
			login.Passkey, login.Secrets.PasskeyKey = nil, nil
			if !login.HasPassword && !login.HasTotp {
				continue
			}
		}
		logins = append(logins, login)
	}
	slices.SortStableFunc(logins, func(a *fill.Login, b *fill.Login) int { return int(max(-1, min(1, b.Updated-a.Updated))) })
	return logins, nil
}

// entry as a fill at origins has it, nil for one that fills nothing anywhere.
func mailFillLoginOf(id Id, entry *protocol.VaultEntry, origins []string) *fill.Login {
	login := &fill.Login{
		Id: fill.Id(id), Title: entry.GetTitle(), Username: entry.GetUsername(), Address: entry.GetAddress(),
		Origins: origins, Updated: int64(entry.GetUpdated()), Secrets: &fill.Secrets{},
	}
	if 0 < len(login.Origins) {
		login.Secrets.Password, login.HasPassword = entry.GetPassword(), entry.GetPassword() != ""
		if totp := mailTotpOf(entry.GetTotp()); totp.Check() == nil {
			login.Secrets.Totp, login.HasTotp = totp, true
		}
	}
	if passkey := entry.GetPasskey(); passkey != nil && mailPasskeyCheckRpId(passkey.GetRpId()) == nil && mailPasskeySiteHolds(entry, passkey.GetRpId()) {
		if credentialId, err := IdFromBytes(passkey.GetCredentialId()); err == nil && 0 < len(passkey.GetPrivateKey()) {
			login.Passkey = &fill.LoginPasskey{
				RpId: passkey.GetRpId(), Id: fill.Id(credentialId), UserHandle: passkey.GetUserHandle(), UserName: passkey.GetUserName(),
			}
			login.Secrets.PasskeyKey = passkey.GetPrivateKey()
		}
	}
	if !login.HasPassword && !login.HasTotp && login.Passkey == nil {
		return nil
	}
	return login
}

// The addresses of the member's categories that take mail now, the newest first.
func (self *MailClient) addressesToFill(ctx context.Context, root string) ([]string, error) {
	burners, err := self.Burners(ctx)
	if err != nil {
		return nil, err
	}
	created := map[string]uint64{}
	for _, burner := range burners {
		if burner.State == protocol.MailBurnerState_MAIL_BURNER_LIVE && burner.Successor == "" {
			created[burner.Label] = burner.CreatedMillis
		}
	}
	entries, err := self.VaultEntries(ctx)
	if err != nil {
		return nil, err
	}
	addresses := []string{}
	labelOf := map[string]string{}
	for _, entry := range entries {
		address := entry.GetAddress()
		recipient, err := ParseMailRecipient(root, address)
		if err != nil || recipient.Kind != MailAddressKindBurner || labelOf[address] != "" {
			continue
		}
		if _, ok := created[recipient.BurnerLabel]; ok {
			labelOf[address] = recipient.BurnerLabel
			addresses = append(addresses, address)
		}
	}
	slices.SortStableFunc(addresses, func(a string, b string) int {
		switch timeA, timeB := created[labelOf[a]], created[labelOf[b]]; {
		case timeA == timeB:
			return strings.Compare(a, b)
		case timeB < timeA:
			return -1
		}
		return 1
	})
	return addresses[:min(len(addresses), mailFillCopyMaxAddressCount)], nil
}

// fill_copy's request and the JSON of its reply. The reply's body is the identities' length, 4 bytes big-endian, the
// identities' JSON, and the sealed copy.
type mailRemoteFillCopyRequest struct {
	Keys  *fill.Keys `json:"keys"`
	Known []byte     `json:"known,omitempty"`
}

// What a paired device is told about a new fill copy: its mark and counts, or that nothing changed.
type mailRemoteFillCopy struct {
	Unchanged  bool   `json:"unchanged,omitempty"`
	Mark       []byte `json:"mark"`
	LoginCount int    `json:"login_count"`
	SpareCount int    `json:"spare_count"`
	More       bool   `json:"more,omitempty"`
}

// The receiver's side of fill_copy and fill_save, for a device that remotePeerConsented let through.
func (self *MailClient) serveRemoteFill(ctx context.Context, call string, body []byte) ([]byte, io.Reader, error) {
	peer, ok := StoragePeerOf(ctx)
	if !ok {
		return nil, nil, ErrMailVaultNotConsented
	}
	if call == MailRemoteCallFillSave {
		saved := &fill.Saved{}
		if err := mailRemoteUnjsonRequest(body, saved); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		err := self.SaveFilled(ctx, saved)
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(struct{}{}, nil)
	}
	request := &mailRemoteFillCopyRequest{}
	if err := mailRemoteUnjsonRequest(body, request); err != nil || request.Keys.Check() != nil {
		return nil, nil, ErrMailClientInvalid
	}
	made, err := self.fillCopy(ctx, &MailFillCopyArgs{Keys: request.Keys, Known: request.Known}, peer.SidecarId)
	if err != nil {
		return nil, nil, err
	}
	reply := &mailRemoteFillCopy{
		Unchanged: made.Unchanged, Mark: made.Mark, LoginCount: made.LoginCount, SpareCount: made.SpareCount, More: made.More,
	}
	if made.Unchanged {
		return mailRemoteServeJson(reply, nil)
	}
	identities, err := json.Marshal(made.Identities)
	if err != nil {
		return nil, nil, err
	}
	head := binary.BigEndian.AppendUint32(nil, uint32(len(identities)))
	return mailRemoteServeJson(reply, io.MultiReader(bytes.NewReader(head), bytes.NewReader(identities), bytes.NewReader(made.Sealed)))
}

// The copy as the receiver seals it for this device. Never cached: the device keeps the copy itself.
func (self *mailRemoteCall) fillCopy(ctx context.Context, args *MailFillCopyArgs) (*MailFillCopy, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	request, err := mailRemoteJson(&mailRemoteFillCopyRequest{Keys: args.Keys, Known: args.Known})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallFillCopy, request)
	if err != nil {
		return nil, err
	}
	defer reply.Close()
	wire := &mailRemoteFillCopy{}
	if err := mailRemoteUnjsonReply(reply.Json, wire); err != nil {
		return nil, err
	}
	made := &MailFillCopy{
		Unchanged: wire.Unchanged, Mark: wire.Mark, LoginCount: wire.LoginCount, SpareCount: wire.SpareCount, More: wire.More,
	}
	if len(wire.Mark) == 0 || wire.Unchanged && !bytes.Equal(wire.Mark, args.Known) {
		return nil, ErrMailRemoteRefused
	}
	if wire.Unchanged {
		return made, nil
	}
	if reply.Body == nil {
		return nil, fmt.Errorf("%w: a copy with nothing in it", ErrMailRemoteRefused)
	}
	content, err := io.ReadAll(reply.Body)
	if err != nil {
		return nil, err
	}
	if len(content) < 4 || int64(len(content)-4) < int64(binary.BigEndian.Uint32(content)) {
		return nil, fmt.Errorf("%w: a copy cut short", ErrMailRemoteRefused)
	}
	length := int(binary.BigEndian.Uint32(content))
	if err := json.Unmarshal(content[4:4+length], &made.Identities); err != nil {
		return nil, fmt.Errorf("%w: identities out of shape", ErrMailRemoteRefused)
	}
	made.Sealed = content[4+length:]
	return made, nil
}

// Makes addresses ahead until this device has count that no site has, and answers how many it made. Each is an outward
// action that the person started by turning filling on. held is how many the last copy had.
func (self *MailClient) KeepSpareBurners(ctx context.Context, held int, count int, action MailConfigActionArgs) (int, error) {
	made := 0
	for held+made < count {
		if _, err := self.CreateBurner(ctx, &MailBurnerCreateArgs{Spare: true, Action: action}); err != nil {
			return made, err
		}
		made += 1
	}
	return made, nil
}

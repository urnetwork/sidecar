package fill

// What a helper saved while no Sidecar could run: a new login, a login's new password, a passkey, an address that was given
// out. The app writes each into the vault the next time it is open (the core's mail_fill_save.go), and until then the helper
// fills it itself.
//
// Each is sealed twice, by HPKE as a copy is: to the app's key, which only the app has and which asks nobody, and to the
// helper's own, which needs the person's unlock. So saving needs no unlock, and reading what was saved does. The stamp says
// that the app or its helper made it, so nobody else can put a login into the vault.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
)

// It is nothing that a helper of this app saved, or it is damaged.
var ErrSavedInvalid = errors.New("what was saved can't be read")

// One thing that a helper saved.
type Saved struct {
	// Its own id, and that of the login it makes: saving it again, or writing it into the vault twice, makes one login.
	Id Id `json:"id"`
	// ms since the epoch
	Made int64 `json:"made"`
	// The site, as Origin spells it; "" for an address that was put into a field of an app or a page that nobody named.
	Origin string `json:"origin,omitempty"`
	// The app's own name where it names no site, for the login's title.
	Title    string `json:"title,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// The login of the vault that it changes, zero for a new one.
	LoginId Id `json:"login_id,omitzero"`
	// The Burner address it was made with, "" for none, and the label where the address was made ahead and is now taken.
	Address string `json:"address,omitempty"`
	Spare   string `json:"spare,omitempty"`
	// A new passkey, nil for none.
	Passkey *SavedPasskey `json:"passkey,omitempty"`
}

// A passkey that a helper made.
type SavedPasskey struct {
	LoginPasskey
	PrivateKey []byte `json:"private_key"`
	// The person said that it takes the place of the one the login has.
	Replace bool `json:"replace,omitempty"`
}

// The bounds of what is saved.
type SavedSettings struct {
	// The most bytes of one: 64 KiB.
	MaxByteCount int
	// The most that wait for the app at once: 256. A helper refuses to save more.
	MaxCount int
}

// The one default.
func DefaultSavedSettings() *SavedSettings {
	return &SavedSettings{MaxByteCount: 64 * 1024, MaxCount: 256}
}

const (
	savedMagic      = "URSAVE\x00\x01"
	savedLengthAt   = len(savedMagic) + len(Id{})
	savedFirstAt    = savedLengthAt + 4
	savedInfo       = "urnetwork burner fill saved v1"
	savedStampLabel = "urnetwork burner fill saved stamp v1"
)

// Who reads one: which of its two seals theirs is.
const (
	savedForApp = iota
	savedForFill
)

// The id of the login that a Burner address of label belongs to: SHA-256's first 16 bytes over the label, so that whoever
// writes it writes the same one.
func LabelId(label string) Id {
	sum := sha256.Sum256([]byte("urnetwork-sidecar-v1/burner-vault-entry\x00" + label))
	return Id(sum[:len(Id{})])
}

// Whether it names something the vault can take.
func (self *Saved) Check() error {
	switch {
	case self == nil || self.Id == (Id{}):
		return ErrSavedInvalid
	case self.Origin != "" && Origin(self.Origin) != self.Origin:
		return ErrSavedInvalid
	case self.Passkey != nil && (!CheckRpId(self.Passkey.RpId) || self.Passkey.Id == (Id{}) || len(self.Passkey.PrivateKey) == 0 ||
		len(self.Passkey.UserHandle) == 0):
		return ErrSavedInvalid
	case self.Passkey == nil && self.Password == "" && self.Address == "":
		return ErrSavedInvalid
	}
	return nil
}

// Seals saved to keys, with the stamp.
func SealSaved(saved *Saved, keys *Keys, stampKey []byte, settings *SavedSettings) ([]byte, error) {
	if err := saved.Check(); err != nil {
		return nil, err
	}
	if err := keys.Check(); err != nil {
		return nil, err
	}
	if len(stampKey) != StampKeyByteCount {
		return nil, ErrKeyInvalid
	}
	plain, err := json.Marshal(saved)
	if err != nil {
		return nil, ErrSavedInvalid
	}
	defer clear(plain)
	if settings.MaxByteCount < len(plain) {
		return nil, ErrCopyTooLarge
	}
	file := append([]byte(savedMagic), saved.Id[:]...)
	file = binary.BigEndian.AppendUint32(file, uint32(len(plain)+sealByteCount))
	for reader, key := range [][]byte{savedForApp: keys.App, savedForFill: keys.Fill} {
		public, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(key)
		if err != nil {
			return nil, ErrKeyInvalid
		}
		kdf, aead := suite()
		enc, sender, err := hpke.NewSender(public, kdf, aead, savedInfoOf(reader, file))
		if err != nil {
			return nil, ErrKeyInvalid
		}
		seal, err := exportedSeal(sender.Export, copyIndexContext)
		if err != nil {
			return nil, err
		}
		file = seal.Seal(append(file, enc...), recordNonce(0), plain, nil)
	}
	return append(file, stampOf(stampKey, savedStampLabel, file)...), nil
}

// HPKE's info: which item it is, and whose seal of it.
func savedInfoOf(reader int, file []byte) []byte {
	return append(append([]byte(savedInfo), byte(reader)), file[:savedFirstAt]...)
}

// Opens the app's seal of one. key is the app's own and asks nobody.
func OpenSavedForApp(file []byte, stampKey []byte, key ecdh.KeyExchanger, settings *SavedSettings) (*Saved, error) {
	return openSaved(file, stampKey, savedForApp, key, settings)
}

// Opens the helper's seal of one. key asks the person, once for a whole unlock.
func OpenSavedForFill(file []byte, stampKey []byte, key ecdh.KeyExchanger, settings *SavedSettings) (*Saved, error) {
	return openSaved(file, stampKey, savedForFill, key, settings)
}

func openSaved(file []byte, stampKey []byte, reader int, key ecdh.KeyExchanger, settings *SavedSettings) (*Saved, error) {
	if len(file) < savedFirstAt+stampByteCount || string(file[:len(savedMagic)]) != savedMagic || len(stampKey) != StampKeyByteCount {
		return nil, ErrSavedInvalid
	}
	content, stamp := file[:len(file)-stampByteCount], file[len(file)-stampByteCount:]
	if !hmac.Equal(stamp, stampOf(stampKey, savedStampLabel, content)) {
		return nil, ErrSavedInvalid
	}
	length := int64(binary.BigEndian.Uint32(content[savedLengthAt:]))
	part := pointByteCount + length
	if length < sealByteCount || int64(settings.MaxByteCount)+sealByteCount < length || int64(len(content)) != int64(savedFirstAt)+2*part {
		return nil, ErrSavedInvalid
	}
	mine := content[int64(savedFirstAt)+int64(reader)*part:][:part]
	recipient, err := openerOf(key, mine[:pointByteCount], savedInfoOf(reader, content))
	if err != nil {
		return nil, err
	}
	seal, err := exportedSeal(recipient.Export, copyIndexContext)
	if err != nil {
		return nil, err
	}
	plain, err := seal.Open(nil, recordNonce(0), mine[pointByteCount:], nil)
	if err != nil {
		return nil, ErrSavedInvalid
	}
	defer clear(plain)
	saved := &Saved{}
	if err := json.Unmarshal(plain, saved); err != nil || saved.Check() != nil || !bytes.Equal(saved.Id[:], content[len(savedMagic):savedLengthAt]) {
		return nil, ErrSavedInvalid
	}
	return saved, nil
}

// Puts what was saved on top of the copy, the oldest first, as the vault will have it once the app has written it: a new
// login, a login's new password or passkey, and an address that is no longer free. What the copy has already changes
// nothing.
func (self *OpenedCopy) Apply(saved []*Saved) {
	saved = slices.Clone(saved)
	slices.SortStableFunc(saved, func(a *Saved, b *Saved) int { return int(max(-1, min(1, a.Made-b.Made))) })
	for _, item := range saved {
		if item.Spare != "" {
			self.Spares = slices.DeleteFunc(self.Spares, func(label string) bool { return label == item.Spare })
		}
		if item.Address != "" && !slices.Contains(self.Addresses, item.Address) {
			self.Addresses = append([]string{item.Address}, self.Addresses...)
		}
		if item.Password == "" && item.Passkey == nil {
			continue
		}
		login := self.applied(item)
		if login == nil {
			continue
		}
		secrets, err := self.Secrets(login)
		if err != nil {
			continue
		}
		login.Secrets = secrets
		login.Updated = max(login.Updated, item.Made)
		if item.Password != "" {
			secrets.Password, login.HasPassword = item.Password, true
			if item.Username != "" {
				login.Username = item.Username
			}
		}
		if item.Passkey != nil {
			named := item.Passkey.LoginPasskey
			secrets.PasskeyKey, login.Passkey = bytes.Clone(item.Passkey.PrivateKey), &named
		}
	}
}

// The login of the copy that item changes, a new one for a new login, and nil where the vault has moved on since.
func (self *OpenedCopy) applied(item *Saved) *Login {
	id := item.LoginId
	if id == (Id{}) {
		id = item.Id
	}
	for _, login := range self.Logins {
		if login.Id == id {
			if item.Made <= login.Updated {
				return nil
			}
			return login
		}
	}
	if item.LoginId != (Id{}) {
		// it was deleted in the app since
		return nil
	}
	for _, login := range self.Logins {
		if item.Passkey == nil && item.Username != "" && login.Username == item.Username && Holds(login.Origins, item.Origin) {
			// the vault writes a new password of an account it has into that login
			if item.Made <= login.Updated {
				return nil
			}
			return login
		}
	}
	login := &Login{Id: id, Title: item.Title, Username: item.Username, Address: item.Address, Secrets: &Secrets{}}
	if item.Origin != "" {
		login.Origins = []string{item.Origin}
		if login.Title == "" {
			login.Title = Host(item.Origin)
		}
	}
	self.Logins = append(self.Logins, login)
	return login
}

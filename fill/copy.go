package fill

// The sealed copy of the logins, for a helper that fills where no Sidecar can run (Apple's AutoFill extension).
//
//	key      a P-256 key that the app's shared keychain holds, in the Secure Enclave where the device has one. Every use of
//	         its private half needs the person's unlock, and it only does Diffie-Hellman (ecdh.KeyExchanger), so no process
//	         ever has it. The app seals to its public half at any time, and asks nobody
//	sealed   HPKE (RFC 9180) in base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256. What it exports are two AES-256-GCM
//	         keys, new with every copy: one for the index, and one for the secrets, a record of its own for each login. So
//	         one unlock opens the names, and only the login that is filled has its secret opened
//	stamp    anybody can seal to a public key. An HMAC under a key that the app and its helper share, and nobody else, says
//	         that the app made this copy. A copy without it is not opened, so it asks for no unlock
//	erased   with the keychain's key gone, a copy that is still somewhere, as in a backup, opens for nobody
//
// The copy holds what a fill needs and nothing more: no notes, no earlier passwords, no mail, no other member's logins.

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

var (
	// It is no copy, a damaged one, or one of a later version. The app makes it again.
	ErrCopyInvalid = errors.New("the copy of the logins can't be read")
	// The app did not make it.
	ErrCopyForeign = errors.New("the copy of the logins is not the app's")
	// It is sealed to another key than the one here. The app makes it again.
	ErrCopyOtherKey = errors.New("the copy of the logins is for another key")
	// It is past the settings' bounds.
	ErrCopyTooLarge = errors.New("the copy of the logins is too large")
	// The keys to seal to are out of shape.
	ErrKeyInvalid = errors.New("no key to seal to")
)

// An id of the vault's: a login's entry, or what a helper saved.
type Id [16]byte

// 32 hex digits.
func (self Id) String() string {
	return hex.EncodeToString(self[:])
}

func (self Id) MarshalText() ([]byte, error) {
	return []byte(self.String()), nil
}

func (self *Id) UnmarshalText(text []byte) error {
	decoded, err := hex.DecodeString(string(text))
	if err != nil || len(decoded) != len(self) {
		return ErrCopyInvalid
	}
	copy(self[:], decoded)
	return nil
}

// The id that text spells, as String writes it.
func ParseId(text string) (Id, error) {
	var id Id
	return id, id.UnmarshalText([]byte(text))
}

// A new random id.
func NewId() Id {
	var id Id
	rand.Read(id[:])
	return id
}

// The bounds of a copy.
type CopySettings struct {
	// The most logins it holds, the ones changed last first: 20,000.
	MaxLoginCount int
	// The most bytes of its index: 16 MiB, which is past MaxLoginCount logins.
	MaxIndexByteCount int
	// The most bytes of one login's secrets: 64 KiB.
	MaxSecretsByteCount int
}

// The one default.
func DefaultCopySettings() *CopySettings {
	return &CopySettings{MaxLoginCount: 20000, MaxIndexByteCount: 16 * 1024 * 1024, MaxSecretsByteCount: 64 * 1024}
}

// What a login's site knows it by, and what it can fill. Its secrets are sealed apart from it.
type Login struct {
	Id       Id     `json:"id"`
	Title    string `json:"title,omitempty"`
	Username string `json:"username,omitempty"`
	// The Burner address it was made with, "" for none.
	Address string `json:"address,omitempty"`
	// Its sites, as StoredOrigin spells them.
	Origins     []string `json:"origins,omitempty"`
	HasPassword bool     `json:"has_password,omitempty"`
	HasTotp     bool     `json:"has_totp,omitempty"`
	// Its passkey without the private key, nil for none.
	Passkey *LoginPasskey `json:"passkey,omitempty"`
	// When it was last changed, ms since the epoch.
	Updated int64 `json:"updated,omitempty"`

	// What a copy is made of. An opened one leaves it nil (OpenedCopy.Secrets).
	Secrets *Secrets `json:"-"`

	// Where its secrets are, among the copy's records.
	At     int64 `json:"at,omitempty"`
	Length int   `json:"length,omitempty"`
}

// A passkey as the site knows it.
type LoginPasskey struct {
	RpId       string `json:"rp_id"`
	Id         Id     `json:"id"`
	UserHandle []byte `json:"user_handle"`
	UserName   string `json:"user_name,omitempty"`
}

// What fills.
type Secrets struct {
	Password string `json:"password,omitempty"`
	Totp     *Totp  `json:"totp,omitempty"`
	// The passkey's P-256 scalar, 32 bytes.
	PasskeyKey []byte `json:"passkey_key,omitempty"`
}

// Everything a helper has to work with.
type Copy struct {
	// ms since the epoch
	Made int64 `json:"made"`
	// The member's domain for Burner addresses, "" while the network has none.
	Zone string `json:"zone,omitempty"`
	// The labels of addresses that were made ahead, and that no site has.
	Spares []string `json:"spares,omitempty"`
	// The current addresses of the member's categories, newest first.
	Addresses []string `json:"addresses,omitempty"`
	Logins    []*Login `json:"logins"`
	// The root that networks' names are below, "" while it isn't known.
	Root string `json:"root,omitempty"`
	// When the app read which addresses below Root came to another network, ms since the epoch, 0 where no login is below it.
	Checked int64 `json:"checked,omitempty"`
	// The vault has more logins than a copy holds.
	More bool `json:"more,omitempty"`
}

// How long a helper fills below Root by one check: a day, as the vault does.
const CheckedMaxAge = 24 * time.Hour

// How far ahead of a helper's clock the device that sealed the copy may be.
const checkedMaxAhead = time.Hour

// Whether the login has a site or a passkey below root, which has no dot at its end.
func (self *Login) Below(root string) bool {
	return root != "" && (self.Passkey != nil && isBelow(self.Passkey.RpId, root) ||
		slices.ContainsFunc(self.Origins, func(origin string) bool { return isBelow(Host(origin), root) }))
}

func isBelow(host string, root string) bool {
	return strings.HasSuffix(host, "."+root)
}

// Takes the sites and the passkeys below Root from each login that was neither checked nor saved within CheckedMaxAge of now:
// an address there may be another network's by now, whose site must not get the password. The app checks again as it opens.
func (self *Copy) LeaveOutUnchecked(now time.Time) {
	if self.Root == "" {
		return
	}
	recent := func(millis int64) bool {
		age := now.Sub(time.UnixMilli(millis))
		return -checkedMaxAhead <= age && age < CheckedMaxAge
	}
	if recent(self.Checked) {
		return
	}
	for _, login := range self.Logins {
		if recent(login.Updated) {
			continue
		}
		login.Origins = slices.DeleteFunc(login.Origins, func(origin string) bool { return isBelow(Host(origin), self.Root) })
		if login.Passkey != nil && isBelow(login.Passkey.RpId, self.Root) {
			login.Passkey = nil
		}
	}
}

// The public halves that a copy names, each SEC 1's uncompressed P-256 point.
type Keys struct {
	// The helper's, whose private half needs the unlock.
	Fill []byte `json:"fill"`
	// The app's, for what the helper saves (saved.go).
	App []byte `json:"app"`
}

// ErrKeyInvalid unless both are points of the curve.
func (self *Keys) Check() error {
	if self == nil {
		return ErrKeyInvalid
	}
	for _, key := range [][]byte{self.Fill, self.App} {
		if _, err := ecdh.P256().NewPublicKey(key); err != nil {
			return ErrKeyInvalid
		}
	}
	return nil
}

// The file: a head, the index's length, the sealed index, and the logins' sealed secrets one after another.
const (
	copyMagic         = "URFILL\x00\x01"
	pointByteCount    = 65
	stampByteCount    = sha256.Size
	sealByteCount     = 16
	copyKeysAt        = len(copyMagic) + len(Id{})
	copyEncAt         = copyKeysAt + 2*pointByteCount
	copyStampAt       = copyEncAt + pointByteCount
	copyIndexLengthAt = copyStampAt + stampByteCount
	copyHeadByteCount = copyIndexLengthAt + 4
	copyInfo          = "urnetwork burner fill copy v1"
	copyStampLabel    = "urnetwork burner fill copy stamp v1"
	copyIndexContext  = "index"
	copyLoginsContext = "logins"
	contentKeyBytes   = 32
)

// The bytes of the stamp's key.
const StampKeyByteCount = 32

func suite() (hpke.KDF, hpke.AEAD) {
	return hpke.HKDFSHA256(), hpke.ExportOnly()
}

// Seals logins and the rest of contents to keys. The logins' Secrets are sealed one by one and stay as they are. The copy is
// not stamped: whoever seals, the app itself or a paired device that has the logins, the app stamps it (StampCopy).
func SealCopy(contents *Copy, keys *Keys, settings *CopySettings) ([]byte, error) {
	if err := keys.Check(); err != nil {
		return nil, err
	}
	head := make([]byte, copyHeadByteCount)
	copy(head, copyMagic)
	copyId := NewId()
	copy(head[len(copyMagic):], copyId[:])
	copy(head[copyKeysAt:], keys.Fill)
	copy(head[copyKeysAt+pointByteCount:], keys.App)

	fillKey, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(keys.Fill)
	if err != nil {
		return nil, ErrKeyInvalid
	}
	kdf, aead := suite()
	enc, sender, err := hpke.NewSender(fillKey, kdf, aead, copyInfoOf(head))
	if err != nil {
		return nil, ErrKeyInvalid
	}
	copy(head[copyEncAt:], enc)
	indexSeal, loginsSeal, err := copySealsOf(sender.Export)
	if err != nil {
		return nil, err
	}

	sealed := *contents
	sealed.Logins = slices.Clone(contents.Logins)
	slices.SortStableFunc(sealed.Logins, func(a *Login, b *Login) int { return cmp.Compare(b.Updated, a.Updated) })
	if settings.MaxLoginCount < len(sealed.Logins) {
		sealed.Logins, sealed.More = sealed.Logins[:settings.MaxLoginCount], true
	}
	records := []byte{}
	for index, login := range sealed.Logins {
		listed := *login
		listed.At, listed.Length = 0, 0
		if login.Secrets != nil {
			secrets, err := json.Marshal(login.Secrets)
			if err != nil {
				return nil, ErrCopyInvalid
			}
			if settings.MaxSecretsByteCount < len(secrets) {
				return nil, ErrCopyTooLarge
			}
			listed.At = int64(len(records))
			// grown ahead, since Seal makes room for its own bytes alone and would copy everything again for each login
			records = loginsSeal.Seal(slices.Grow(records, len(secrets)+sealByteCount), recordNonce(uint64(index)), secrets, recordOf(copyId, login.Id))
			listed.Length = len(records) - int(listed.At)
			clear(secrets)
		}
		sealed.Logins[index] = &listed
	}
	index, err := json.Marshal(&sealed)
	if err != nil {
		return nil, ErrCopyInvalid
	}
	if settings.MaxIndexByteCount < len(index) {
		return nil, ErrCopyTooLarge
	}
	binary.BigEndian.PutUint32(head[copyIndexLengthAt:], uint32(len(index)+sealByteCount))
	file := slices.Grow(head, len(index)+sealByteCount+len(records))
	file = indexSeal.Seal(file, recordNonce(0), index, copyIndexOf(head))
	return append(file, records...), nil
}

// Says that the app made file, which SealCopy answered: writes the stamp into it.
func StampCopy(file []byte, stampKey []byte) error {
	if len(file) < copyHeadByteCount || string(file[:len(copyMagic)]) != copyMagic || len(stampKey) != StampKeyByteCount {
		return ErrCopyInvalid
	}
	copy(file[copyStampAt:], stampOf(stampKey, copyStampLabel, file[:copyStampAt]))
	return nil
}

// A copy's head, which is read without an unlock.
type CopyHead struct {
	Keys Keys
	head []byte
}

// Reads the head of a copy and checks that the app made it.
func ReadCopyHead(file io.ReaderAt, stampKey []byte) (*CopyHead, error) {
	head := make([]byte, copyHeadByteCount)
	if _, err := file.ReadAt(head, 0); err != nil || string(head[:len(copyMagic)]) != copyMagic {
		return nil, ErrCopyInvalid
	}
	if len(stampKey) != StampKeyByteCount || !hmac.Equal(head[copyStampAt:copyIndexLengthAt], stampOf(stampKey, copyStampLabel, head[:copyStampAt])) {
		return nil, ErrCopyForeign
	}
	keys := Keys{Fill: head[copyKeysAt : copyKeysAt+pointByteCount], App: head[copyKeysAt+pointByteCount : copyEncAt]}
	if err := keys.Check(); err != nil {
		return nil, ErrCopyInvalid
	}
	return &CopyHead{Keys: keys, head: head}, nil
}

// A copy that was opened with the person's unlock. It holds the names, the key of the secrets, and no secret.
type OpenedCopy struct {
	Copy
	Keys Keys

	copyId    Id
	file      io.ReaderAt
	recordsAt int64
	logins    cipher.AEAD
	settings  *CopySettings
	// each login's number in the copy, which its secrets are sealed under
	numbers map[Id]uint64
}

// Opens a copy with key, which asks the person. Its error is key's own where they don't unlock.
func OpenCopy(file io.ReaderAt, stampKey []byte, key ecdh.KeyExchanger, settings *CopySettings) (*OpenedCopy, error) {
	read, err := ReadCopyHead(file, stampKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(read.Keys.Fill, key.PublicKey().Bytes()) {
		return nil, ErrCopyOtherKey
	}
	indexLength := int64(binary.BigEndian.Uint32(read.head[copyIndexLengthAt:]))
	if indexLength < sealByteCount || int64(settings.MaxIndexByteCount)+sealByteCount < indexLength {
		return nil, ErrCopyTooLarge
	}
	recipient, err := openerOf(key, read.head[copyEncAt:copyStampAt], copyInfoOf(read.head))
	if err != nil {
		return nil, err
	}
	indexSeal, loginsSeal, err := copySealsOf(recipient.Export)
	if err != nil {
		return nil, err
	}
	index := make([]byte, indexLength)
	if _, err := file.ReadAt(index, int64(copyHeadByteCount)); err != nil {
		return nil, ErrCopyInvalid
	}
	index, err = indexSeal.Open(index[:0], recordNonce(0), index, copyIndexOf(read.head))
	if err != nil {
		return nil, ErrCopyInvalid
	}
	opened := &OpenedCopy{
		Keys: read.Keys, copyId: Id(read.head[len(copyMagic):copyKeysAt]), file: file, recordsAt: int64(copyHeadByteCount) + indexLength,
		logins: loginsSeal, settings: settings, numbers: map[Id]uint64{},
	}
	if err := json.Unmarshal(index, &opened.Copy); err != nil {
		return nil, ErrCopyInvalid
	}
	clear(index)
	for number, login := range opened.Logins {
		if login == nil || login.At < 0 || login.Length < 0 || settings.MaxSecretsByteCount+sealByteCount < login.Length {
			return nil, ErrCopyInvalid
		}
		opened.numbers[login.Id] = uint64(number)
	}
	return opened, nil
}

// The secrets of one login of the copy: the one that the person chose. Never nil without an error.
func (self *OpenedCopy) Secrets(login *Login) (*Secrets, error) {
	if login.Secrets != nil {
		return login.Secrets, nil
	}
	number, ok := self.numbers[login.Id]
	if !ok || self.logins == nil {
		return nil, ErrCopyInvalid
	}
	secrets := &Secrets{}
	if login.Length == 0 {
		return secrets, nil
	}
	record := make([]byte, login.Length)
	if _, err := self.file.ReadAt(record, self.recordsAt+login.At); err != nil && !errors.Is(err, io.EOF) {
		return nil, ErrCopyInvalid
	}
	record, err := self.logins.Open(record[:0], recordNonce(number), record, recordOf(self.copyId, login.Id))
	if err != nil {
		return nil, ErrCopyInvalid
	}
	defer clear(record)
	if err := json.Unmarshal(record, secrets); err != nil {
		return nil, ErrCopyInvalid
	}
	return secrets, nil
}

// Lets go of the names and the key: nothing more opens without another unlock.
func (self *OpenedCopy) Close() {
	self.logins = nil
	self.Copy = Copy{}
	self.numbers = nil
}

// HPKE's recipient for key, whose exchange asks the person: its error is told as it is.
func openerOf(key ecdh.KeyExchanger, enc []byte, info []byte) (*hpke.Recipient, error) {
	// the exchange is done once, before HPKE, so that HPKE's error is never taken for the person's no
	asked := &askedKey{KeyExchanger: key}
	private, err := hpke.NewDHKEMPrivateKey(asked)
	if err != nil {
		return nil, ErrKeyInvalid
	}
	kdf, aead := suite()
	recipient, err := hpke.NewRecipient(enc, private, kdf, aead, info)
	if asked.err != nil {
		return nil, asked.err
	}
	if err != nil {
		return nil, ErrCopyInvalid
	}
	return recipient, nil
}

// Remembers why an exchange failed, which HPKE wraps in words of its own.
type askedKey struct {
	ecdh.KeyExchanger
	err error
}

func (self *askedKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	shared, err := self.KeyExchanger.ECDH(peer)
	self.err = err
	return shared, err
}

// The two keys of a copy's contents.
func copySealsOf(export func(context string, length int) ([]byte, error)) (index cipher.AEAD, logins cipher.AEAD, err error) {
	if index, err = exportedSeal(export, copyIndexContext); err != nil {
		return nil, nil, err
	}
	if logins, err = exportedSeal(export, copyLoginsContext); err != nil {
		return nil, nil, err
	}
	return index, logins, nil
}

func exportedSeal(export func(context string, length int) ([]byte, error), context string) (cipher.AEAD, error) {
	key, err := export(context, contentKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: no content key", ErrKeyInvalid)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: no content key", ErrKeyInvalid)
	}
	return cipher.NewGCM(block)
}

// HPKE's info: which copy it is, and whom it and what is saved from it are for.
func copyInfoOf(head []byte) []byte {
	return append([]byte(copyInfo), head[:copyEncAt]...)
}

// What the index is bound to: the head without the stamp, and the index's length.
func copyIndexOf(head []byte) []byte {
	return append(bytes.Clone(head[:copyStampAt]), head[copyIndexLengthAt:copyHeadByteCount]...)
}

// What a login's secrets are bound to.
func recordOf(copyId Id, loginId Id) []byte {
	return append(bytes.Clone(copyId[:]), loginId[:]...)
}

// A key seals each number once.
func recordNonce(number uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4, 12), number)
}

func stampOf(stampKey []byte, label string, content []byte) []byte {
	mac := hmac.New(sha256.New, stampKey)
	mac.Write([]byte(label))
	mac.Write(content)
	return mac.Sum(nil)
}

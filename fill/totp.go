package fill

// RFC 6238's one-time code: RFC 4226's HOTP over the count of period-second steps since the epoch.

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"time"
)

// A Totp that no code comes from: a field left out, or out of RFC 4226's range. The error names no value.
var ErrTotpInvalid = errors.New("one-time code settings invalid")

// The hashes of a Totp, numbered as VaultTotpAlgorithm is.
const (
	TotpSha1   = 1
	TotpSha256 = 2
	TotpSha512 = 3
)

// RFC 4226 §5.3's code lengths, and a secret's bound: format values.
const (
	totpMinDigitCount      = 6
	totpMaxDigitCount      = 8
	totpSecretMaxByteCount = 1024
)

// What a login's one-time codes are made of. Every field is set.
type Totp struct {
	Secret    []byte `json:"secret"`
	Algorithm int    `json:"algorithm"`
	Digits    int    `json:"digits"`
	// Seconds.
	Period int64 `json:"period"`
}

// ErrTotpInvalid unless every field is set and in range.
func (self *Totp) Check() error {
	switch {
	case self == nil:
		return fmt.Errorf("%w: none", ErrTotpInvalid)
	case self.Algorithm < TotpSha1 || TotpSha512 < self.Algorithm:
		return fmt.Errorf("%w: algorithm %d", ErrTotpInvalid, self.Algorithm)
	case self.Digits < totpMinDigitCount || totpMaxDigitCount < self.Digits:
		return fmt.Errorf("%w: %d digits", ErrTotpInvalid, self.Digits)
	case self.Period <= 0:
		return fmt.Errorf("%w: no period", ErrTotpInvalid)
	case len(self.Secret) == 0 || totpSecretMaxByteCount < len(self.Secret):
		return fmt.Errorf("%w: a secret of %d bytes", ErrTotpInvalid, len(self.Secret))
	}
	return nil
}

// The code for at, and when it stops being the code: the end of at's period, after which the next one's holds.
func (self *Totp) Code(at time.Time) (string, time.Time, error) {
	if err := self.Check(); err != nil {
		return "", time.Time{}, err
	}
	unixSeconds := at.Unix()
	if unixSeconds < 0 {
		return "", time.Time{}, fmt.Errorf("%w: a time before the epoch", ErrTotpInvalid)
	}
	period := uint64(self.Period)
	counter := uint64(unixSeconds) / period
	if math.MaxInt64/period < counter+1 {
		return "", time.Time{}, fmt.Errorf("%w: a time past the last period", ErrTotpInvalid)
	}
	newHash := map[int]func() hash.Hash{TotpSha1: sha1.New, TotpSha256: sha256.New, TotpSha512: sha512.New}[self.Algorithm]
	mac := hmac.New(newHash, self.Secret)
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac.Write(message[:])
	sum := mac.Sum(nil)
	// RFC 4226 §5.4's dynamic truncation: 31 bits at the offset the last byte's low nibble names
	offset := sum[len(sum)-1] & 0x0f
	truncated := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	modulus := uint32(1)
	for range self.Digits {
		modulus *= 10
	}
	code := fmt.Sprintf("%0*d", self.Digits, truncated%modulus)
	return code, time.Unix(int64((counter+1)*period), 0).UTC(), nil
}

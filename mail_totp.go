//go:build !ios_extension

// A vault entry's one-time auth (§15.8, R-MAIL-4; MAIL-M8-02): RFC 6238's TOTP, which is RFC 4226 §5's HOTP over the
// count of period-second steps since the Unix epoch (T0 = 0), under HMAC-SHA-1, HMAC-SHA-256 or HMAC-SHA-512 as the
// entry's totp names. A writer sets every field of a VaultTotp (MAIL-FORMAT.md), so one that leaves a field out is
// refused rather than defaulted: 6 to 8 digits (RFC 4226 §5.3), a positive period, a secret of at least one byte. The
// secret is the HMAC key: it reaches testHookSecret before its first use and never a log or an error (I-7).
//
// MAIL-M8-03's OneTimeCodes merges these with i/'s one_time_code. On every leg but the extension's. Package-level
// functions are safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

// A VaultTotp no code comes from: a field left out or out of RFC 4226's range. The error names no value.
var ErrMailTotpInvalid = errors.New("mail totp invalid")

// The code for at, and when it stops being the code: the end of at's period, after which the next period's holds.
func MailTotpCode(totp *protocol.VaultTotp, at time.Time) (string, time.Time, error) {
	if err := mailTotpCheck(totp); err != nil {
		return "", time.Time{}, err
	}
	testHookSecret("vault_totp_secret", totp.GetSecret())
	code, validUntil, err := mailTotpOf(totp).Code(at)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: %w", ErrMailTotpInvalid, err)
	}
	return code, validUntil, nil
}

// ErrMailTotpInvalid unless every field is set and in range.
func mailTotpCheck(totp *protocol.VaultTotp) error {
	if err := mailTotpOf(totp).Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrMailTotpInvalid, err)
	}
	return nil
}

// totp as fill's, which makes the codes: nil for none.
func mailTotpOf(totp *protocol.VaultTotp) *fill.Totp {
	if totp == nil {
		return nil
	}
	return &fill.Totp{
		Secret: totp.GetSecret(), Algorithm: int(totp.GetAlgorithm()),
		Digits: int(min(totp.GetDigits(), math.MaxInt32)), Period: int64(totp.GetPeriod()),
	}
}

//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"net/http"
	"time"
)

// Cookies that an earlier front of this device left in a member's browser, sealed under the device's own front key as
// that front sealed them, so a case can bring one back to the front of today (QD-2171). None names the member's user.
type TlsEarlierCookiesForTest struct {
	// A session as v1 holds it, which had no place for the user.
	SessionV1 *http.Cookie
	// A session as v2 holds it whose issuer named no user.
	SessionV2 *http.Cookie
	// A members-device login of v1 that waits for the device's statement.
	DeviceStepV1 *http.Cookie
}

// memberId's cookies for origin, live from now until end. device is the consented device a members-device session
// names, zero for a members one.
func (self *Sidecar) TlsEarlierCookiesForTest(origin string, memberId Id, device Id, now time.Time, end time.Time) (*TlsEarlierCookiesForTest, error) {
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return nil, ErrSidecarNoIdentity
	}
	_, secrets, err := self.tlsDevice()
	if err != nil {
		return nil, err
	}
	sealer, err := newTlsSessionSealer(secrets, *networkId)
	if err != nil {
		return nil, err
	}
	session := &tlsSession{kind: tlsSessionKindMembers, memberId: memberId, deviceSidecarId: device, issueTime: now, expireTime: end}
	if device != (Id{}) {
		session.kind = tlsSessionKindMembersDevice
	}
	if _, err := cryptorand.Read(session.sessionId[:]); err != nil {
		return nil, err
	}

	sessionV1 := append([]byte{}, session.sessionId[:]...)
	sessionV1 = append(sessionV1, memberId.Bytes()...)
	sessionV1 = binary.BigEndian.AppendUint64(sessionV1, uint64(now.UnixMilli()))
	sessionV1 = binary.BigEndian.AppendUint64(sessionV1, uint64(end.UnixMilli()))
	if device != (Id{}) {
		sessionV1 = append(sessionV1, device.Bytes()...)
	}
	v1, err := sealer.seal(sealer.session, tlsFrontCookieVersion, tlsSessionCookieName, origin, "", sessionV1)
	if err != nil {
		return nil, err
	}
	v2, err := sealer.sealSession(origin, session)
	if err != nil {
		return nil, err
	}

	stepV1 := make([]byte, tlsEdgeLoginNonceByteCount, tlsDevicePendingFixedByteCount+1)
	if _, err := cryptorand.Read(stepV1); err != nil {
		return nil, err
	}
	stepV1 = append(stepV1, memberId.Bytes()...)
	stepV1 = binary.BigEndian.AppendUint64(stepV1, uint64(end.UnixMilli()))
	stepV1 = append(stepV1, "/"...)
	step, err := sealer.seal(sealer.preLogin, tlsFrontCookieVersion, tlsDevicePendingCookieName, origin, "", stepV1)
	if err != nil {
		return nil, err
	}
	return &TlsEarlierCookiesForTest{
		SessionV1:    &http.Cookie{Name: tlsSessionCookieName, Value: v1, Path: "/", Secure: true},
		SessionV2:    &http.Cookie{Name: tlsSessionCookieName, Value: v2, Path: "/", Secure: true},
		DeviceStepV1: &http.Cookie{Name: tlsDevicePendingCookieName, Value: step, Path: "/", Secure: true},
	}, nil
}

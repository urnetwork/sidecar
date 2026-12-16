// The device-code fixture uses RFC 8628 polling semantics under the issuer's clock.
// Its verification endpoint stands in for a synthetic person's answer.

package computetest

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type fakePlanDeviceCode struct {
	clientId string
	scopes   []string
	expires  time.Time
	interval time.Duration
	nextPoll time.Time
	person   string
	denied   bool
	redeemed bool
}

func (self *FakePlanIssuer) serveDevice(w http.ResponseWriter, request *http.Request) {
	form, ok := fakePlanParseForm(w, request)
	if !ok {
		return
	}
	self.oauth.stateLock.Lock()
	defer self.oauth.stateLock.Unlock()
	if request.URL.Path == fakePlanVerifyPath {
		self.answerDeviceWithLock(w, form)
		return
	}
	client, refusal := self.oauth.authenticateClientWithLock(request, form)
	if refusal != nil {
		self.oauth.writeError(w, refusal)
		return
	}
	scopes := fakeOauthScopes(form.Get("scope"))
	for _, scope := range scopes {
		if !slices.Contains(self.oauth.supportedScopes, scope) {
			fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidScope, "computetest: unknown fixture scope")
			return
		}
	}
	now := self.oauth.now()
	deviceCode := self.oauth.drawWithLock("plan device code")
	userCode := self.allocateUserCodeWithLock(deviceCode, now)
	if userCode == "" {
		fakePlanWriteError(w, http.StatusServiceUnavailable, FakeOauthTemporarilyUnavailable, "computetest: no free user code within the fixture bound")
		return
	}
	code := &fakePlanDeviceCode{
		clientId: client.args.Id, scopes: scopes, expires: now.Add(self.settings.DeviceCodeLife),
		interval: self.settings.DevicePollInterval, nextPoll: now.Add(self.settings.DevicePollInterval),
	}
	self.deviceCodes[deviceCode], self.userCodes[userCode] = code, code
	verify := "https://" + self.host + fakePlanVerifyPath
	fakeOauthWriteJson(w, http.StatusOK, map[string]any{
		"device_code": deviceCode, "user_code": userCode, "verification_uri": verify,
		"verification_uri_complete": verify + "?" + url.Values{"user_code": {userCode}}.Encode(),
		"expires_in":                int64(self.settings.DeviceCodeLife / time.Second), "interval": int64(code.interval / time.Second),
	})
}

// Frees expired user codes and searches from the seeded candidate up to the
// configured attempt bound. The opaque device code keeps its expiry response.
func (self *FakePlanIssuer) allocateUserCodeWithLock(deviceCode string, now time.Time) string {
	for userCode, issued := range self.userCodes {
		if !now.Before(issued.expires) {
			delete(self.userCodes, userCode)
		}
	}
	first := fakeBytes(self.oauth.seed, deviceCode, self.settings.DeviceUserCodeBytes)
	candidate := slices.Clone(first)
	for range self.settings.DeviceUserCodeMaxAttempts {
		userCode := strings.ToUpper(hex.EncodeToString(candidate))
		if self.userCodes[userCode] == nil {
			return userCode
		}

		for i := len(candidate) - 1; 0 <= i; i-- {
			candidate[i]++
			if candidate[i] != 0 {
				break
			}
		}
		if slices.Equal(candidate, first) {
			break
		}
	}
	return ""
}

func (self *FakePlanIssuer) answerDeviceWithLock(w http.ResponseWriter, form url.Values) {
	code := self.userCodes[form.Get("user_code")]
	person := form.Get("person")
	if code == nil || !self.oauth.now().Before(code.expires) || self.oauth.users[person] == nil {
		fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: the code or person is unavailable")
		return
	}
	if code.person != "" || code.denied || code.redeemed {
		fakePlanWriteError(w, http.StatusConflict, FakeOauthInvalidRequest, "computetest: the code already has an answer")
		return
	}
	switch form.Get("decision") {
	case "approve":
		code.person = person
	case "deny":
		code.denied = true
	default:
		fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: expected approve or deny")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (self *FakePlanIssuer) pollWithLock(client *fakeOauthClient, deviceCode string) (map[string]any, *fakeOauthError) {
	code := self.deviceCodes[deviceCode]
	if code == nil || code.clientId != client.args.Id || code.redeemed {
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidGrant}
	}
	now := self.oauth.now()
	if !now.Before(code.expires) {
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: "expired_token"}
	}
	if now.Before(code.nextPoll) {
		remaining := max(0, self.settings.DeviceCodeLife-code.interval)
		code.interval += min(remaining, self.settings.DeviceSlowDown)
		code.nextPoll = now.Add(code.interval)
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: "slow_down"}
	}
	code.nextPoll = now.Add(code.interval)
	if code.denied {
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthAccessDenied}
	}
	if code.person == "" {
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: "authorization_pending"}
	}
	if self.tierDenied[code.person] {
		return nil, &fakeOauthError{status: http.StatusForbidden, code: FakePlanNotAllowed}
	}
	grant := self.oauth.newGrantWithLock(code.person, client, code.scopes, true)
	code.redeemed = true
	return self.oauth.tokenAnswerWithLock(grant, grant.current, grant.scopes, "", nil)
}

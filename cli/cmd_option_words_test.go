package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an option takes, in each way a person may write it, and what a refusal names.
func TestUrOptionWords(t *testing.T) {
	for text, want := range map[string]time.Duration{"24h": 24 * time.Hour, "90m": 90 * time.Minute, "7d": 7 * 24 * time.Hour, "65535d": 65535 * 24 * time.Hour} {
		if duration, err := urDaysDuration(text); err != nil || duration != want {
			t.Errorf("%s is %s: %v", text, duration, err)
		}
	}
	for _, text := range []string{"", "d", "0d", "-1d", "0h", "-2h", "7", "70000d", "seven days"} {
		if duration, err := urDaysDuration(text); err == nil {
			t.Errorf("%q is %s", text, duration)
		}
	}
	for _, word := range []string{"network_admin", "network-admin", "Network admin"} {
		if role, err := urAdminMemberRole(word); err != nil || role != bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN {
			t.Errorf("%q is %s: %v", word, role, err)
		}
	}
	if _, err := urAdminMemberRole("chief"); err == nil || !strings.Contains(err.Error(), "network_admin") {
		t.Errorf("a role that isn't there: %v", err)
	}
	_, err := urAdminSettingsFeatureOf("nothing")
	if err == nil {
		t.Fatal("a feature that isn't there")
	}
	for bit := range 32 {
		feature := sidecar.AuthFeature(1) << bit
		if name := feature.String(); !strings.HasPrefix(name, "bit") && !strings.Contains(err.Error(), name) {
			t.Errorf("the refusal leaves out %s: %v", name, err)
		}
	}
}

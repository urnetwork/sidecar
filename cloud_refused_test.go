//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A cloud's quota, billing and capacity refusals and its own stops (DESIGN.md §18's CLOUD_REFUSED; ENC-5): they keep
// the device's access and say the cloud's own code, and a step that waits on the VM is given its wait.

package sidecar

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Google's 403 for a spent quota or a project without billing is no refusal of the credential, whichever of its error
// forms names it, while a plain 403 still is one.
func TestCloudGcpHoldsAreNotRefusedCredentials(t *testing.T) {
	for _, c := range []struct {
		body string
		code string
	}{
		{body: `{"error":{"status":"PERMISSION_DENIED","details":[{"reason":"BILLING_DISABLED"}]}}`, code: CloudCodeRefused},
		{body: `{"error":{"errors":[{"reason":"quotaExceeded"}]}}`, code: CloudCodeRefused},
		{body: `{"error":{"status":"PERMISSION_DENIED"}}`, code: CloudCodeSignIn},
		{body: `{"error":{"status":"PERMISSION_DENIED","details":[{"reason":"IAM_PERMISSION_DENIED"}]}}`, code: CloudCodeSignIn},
	} {
		refusal := cloudGcpRefusal(http.StatusForbidden, []byte(c.body))
		if held := c.code == CloudCodeRefused; held == errors.Is(refusal, errCloudGcpDenied) || held != errors.Is(refusal, errCloudGcpHeld) {
			t.Errorf("%s reads as %v", c.body, refusal)
		}
		if err := cloudGcpEngineError(refusal); CloudErrorCode(err) != c.code {
			t.Errorf("%s answers %v, want %s", c.body, err, c.code)
		}
	}
}

// An EC2 code that holds the account back is CLOUD_REFUSED with AWS's code, whatever its status; any other 403 is the
// device's access removed.
func TestCloudAwsHoldsAreNotRefusedAccess(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
		want   string
	}{
		{status: http.StatusBadRequest, code: "VcpuLimitExceeded", want: CloudCodeRefused},
		{status: http.StatusForbidden, code: "Blocked", want: CloudCodeRefused},
		{status: http.StatusInternalServerError, code: "InsufficientInstanceCapacity", want: CloudCodeRefused},
		{status: http.StatusForbidden, code: "UnauthorizedOperation", want: CloudCodeAccessRemoved},
	} {
		err := cloudAwsRefusal(&cloudAwsStatusError{status: c.status, code: c.code})
		if CloudErrorCode(err) != c.want {
			t.Errorf("%d %s answers %v, want %s", c.status, c.code, err, c.want)
		}
		if c.want == CloudCodeRefused && !strings.Contains(err.Error(), c.code) {
			t.Errorf("%v does not name %s", err, c.code)
		}
	}
}

// The cloud's words are one printable line within the bound, or none.
func TestCloudWordsArePrintableOrNone(t *testing.T) {
	limit := DefaultCloudGcpSettings().ReasonMaxByteCount
	if aws := DefaultCloudAwsSettings().ReasonMaxByteCount; aws != limit || limit != 256 {
		t.Fatalf("a status carries %d bytes of AWS's words and %d of Google's", aws, limit)
	}
	for words, want := range map[string]string{
		" Billing is disabled. ":     "Billing is disabled.",
		"two\nlines":                 "",
		"\x1b[2Jcleared":             "",
		"\xff":                       "",
		strings.Repeat("a", limit+1): "",
		strings.Repeat("a", limit):   strings.Repeat("a", limit),
	} {
		if got := cloudWords(words, limit); got != want {
			t.Errorf("%q reads as %q, want %q", words, got, want)
		}
	}
}

// The boot step outlives its first invite and that invite's replacement, and an enclave's evidence step the evidence's
// wait, so neither ends in a step's timeout before the refusal or the replacement its wait leads to.
func TestCloudWaitingStepsOutliveTheirWaits(t *testing.T) {
	settings := DefaultCloudSettings()
	if least := settings.InviteLifetime + settings.ConsoleWaitTimeout; settings.stepTimeout(CloudStepBoot) <= least {
		t.Errorf("the boot step ends after %s, within its waits of %s", settings.stepTimeout(CloudStepBoot), least)
	}
	if settings.stepTimeout(CloudStepEvidence) <= settings.Enclave.EvidenceWaitTimeout {
		t.Errorf("the evidence step ends after %s, within its wait of %s", settings.stepTimeout(CloudStepEvidence), settings.Enclave.EvidenceWaitTimeout)
	}
	if settings.stepTimeout(CloudStepCreate) != settings.StepTimeout || settings.StepTimeout <= time.Minute {
		t.Errorf("the create step ends after %s", settings.stepTimeout(CloudStepCreate))
	}
}

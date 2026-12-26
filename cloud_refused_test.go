//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A cloud's quota, billing and capacity refusals and its own stops (DESIGN.md §18's CLOUD_REFUSED; ENC-5): they keep
// the device's access and say the cloud's own code, and a step that waits on the VM is given its wait.

package sidecar

import (
	"context"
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

// A cloud that replaces invites and keeps the end of the first call the wizard makes to it in each step.
type testCloudStepEndsAdapter struct {
	*testCloudReplacingAdapter
	ends map[string]time.Time
}

func (self *testCloudStepEndsAdapter) keepEnd(ctx context.Context, call string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, kept := self.ends[call]; !kept {
		self.ends[call], _ = ctx.Deadline()
	}
}

// Keeps the create step's end.
func (self *testCloudStepEndsAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	self.keepEnd(ctx, "create")
	return self.testCloudReplacingAdapter.CreateStack(ctx, args)
}

// Keeps the boot step's end.
func (self *testCloudStepEndsAdapter) ReadConsole(ctx context.Context, stack *CloudStackResources, maxByteCount int64) ([]byte, error) {
	self.keepEnd(ctx, "console")
	return self.testCloudReplacingAdapter.ReadConsole(ctx, stack, maxByteCount)
}

// A create gives its boot step the whole of both invites' waits beside the step's own time, and no other step more than
// that time: a boot step that ended with the others would end before its first invite lapses, and a slow first boot
// would never get its second invite. The world's clock passes the waits, so only each call's own end says how long the
// step had.
func TestCloudCreateGivesTheBootStepItsWaits(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	adapter := &testCloudStepEndsAdapter{testCloudReplacingAdapter: &testCloudReplacingAdapter{testCloudAdapter: world.adapter}, ends: map[string]time.Time{}}
	world.adapter.silent = true
	world.rebuild(t, adapter)
	start := time.Now()
	_, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if CloudErrorCode(err) != CloudCodeEnroll || len(world.adapter.replaced) != 1 {
		t.Fatalf("a VM that never boots: %d invites replaced, %v", len(world.adapter.replaced), err)
	}
	end := time.Now()
	create, boot := adapter.ends["create"], adapter.ends["console"]
	if create.IsZero() || end.Add(world.settings.StepTimeout).Before(create) {
		t.Errorf("the create step had until %s, past its own time", create)
	}
	if waits := 2 * world.settings.InviteLifetime; boot.Before(start.Add(world.settings.StepTimeout + waits)) {
		t.Errorf("the boot step had %s, within its waits of %s", boot.Sub(start), waits)
	}
}

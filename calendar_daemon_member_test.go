//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/json"
	"testing"
)

// calendar.link.member answers the links of the member this device's verified admission names, and reads nothing for
// any other member or for none.
func TestDaemonCalendarLinksForMemberBindsTheMember(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	owner := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	link, err := owner.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "a synthetic app password"))
	if err != nil {
		t.Fatal(err)
	}
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: owner.repos}
	owner.store.repos = repos
	core, _ := newTestCalendarLinkReadCore(t, owner)
	started := startTestDaemon(t, nil)
	for _, method := range DaemonCalendarMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := started.daemon.AddSidecar(NewId(), core); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	for name, refused := range map[string]struct {
		memberId Id
		code     string
	}{
		"another member": {memberId: NewId(), code: DaemonCalendarCodeRefused},
		"no member":      {memberId: Id{}, code: DaemonCalendarCodeInvalid},
	} {
		reply := &DaemonCalendarRefusalReply{}
		if err := client.Call(t.Context(), DaemonMethodCalendarLinkMember, &DaemonCalendarMemberParams{MemberId: refused.memberId}, false, reply); err != nil {
			t.Fatal(err)
		}
		if reply.Refusal == nil || reply.Refusal.Code != refused.code || len(repos.members) != 0 {
			t.Errorf("%s: %+v after %d reads", name, reply.Refusal, len(repos.members))
		}
	}
	raw := json.RawMessage{}
	if err := client.Call(t.Context(), DaemonMethodCalendarLinkMember, &DaemonCalendarMemberParams{MemberId: member}, false, &raw); err != nil {
		t.Fatal(err)
	}
	views := []*CalendarLinkView{}
	if err := json.Unmarshal(raw, &views); err != nil || len(views) != 1 || views[0].RepoId != link.RepoId {
		t.Fatalf("the member's links: %s, %v", raw, err)
	}
}

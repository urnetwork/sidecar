// `ur status`'s directory section (RECORD-M6-20): each hosted network's waiting erasures printed as the daemon gives
// them, a network with none printing nothing.

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusDirectoryPrintsWaitingErasures(t *testing.T) {
	team, personal := sidecar.NewId(), sidecar.NewId()
	hosted := []sidecar.DaemonNetwork{{NetworkId: team}, {NetworkId: personal}}
	calls := 0
	reply := urStatusDirectoryOf(hosted, func(running *sidecar.Sidecar) []string {
		calls += 1
		if calls == 2 {
			return nil
		}
		return []string{"directory: the erasure for repo r is pending for 25h (request q): it waits for a directory admin's daemon"}
	})
	if len(reply.Networks) != 1 || reply.Networks[0].NetworkId != team {
		t.Fatalf("the reply: %+v", reply.Networks)
	}
	cli, stdout, _ := newTestUrCli("")
	printUrDirectoryReply(cli, reply)
	if text := stdout.String(); !strings.Contains(text, "is pending for 25h (request q)") || strings.Count(text, "\n") != 1 {
		t.Errorf("the lines:\n%s", text)
	}
}

// An erasure with a part left says so with the time of the last try, not only that it goes on.
func TestUrStatusSaysAPartOfAnErasureIsLeft(t *testing.T) {
	repoId := sidecar.NewId()
	at := time.Date(2026, time.December, 24, 7, 20, 30, 0, time.UTC)
	erasing := "erasure:    still erasing in repo " + repoId.String()
	for _, c := range []struct {
		erasure *sidecar.SidecarErasure
		want    string
	}{
		{erasure: &sidecar.SidecarErasure{State: sidecar.SidecarErasureRewriting}, want: erasing},
		{
			erasure: &sidecar.SidecarErasure{State: sidecar.SidecarErasureRewriting, ObjectsLeft: 3, Unreached: at},
			want:    erasing + ", 3 files left; a part is left that couldn't be reached, last tried 2026-12-24 07:20 UTC",
		},
		{
			erasure: &sidecar.SidecarErasure{State: sidecar.SidecarErasureWaiting, ObjectsLeft: 2, NextTry: at.Add(time.Hour)},
			want:    erasing + ", 2 files left, goes on at 2026-12-24 08:20 UTC",
		},
	} {
		if line := urStandingErasureLine(repoId, c.erasure); line != c.want {
			t.Errorf("the line:\n%s\nwant:\n%s", line, c.want)
		}
	}
}

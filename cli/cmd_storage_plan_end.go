// What ur storage status says once a plan has ended that kept the storage on our servers (DaemonStorageState.PlanEnd): the
// day it is deleted, what goes and what stays, and the ways out. The app's Storage page says the same.

package cli

import (
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urStorageEndWhat     = "That's your files and mail, your agents' sessions and notes, and the passwords and keys you saved. Your account, devices and settings stay."
	urStorageEndReadOnly = "You can still read everything. New mail and files need a plan or credit."
)

// None while no plan has ended.
func urStoragePlanEndLines(state *sidecar.DaemonStorageState, now time.Time) []string {
	end := state.PlanEnd
	if end == nil {
		return nil
	}
	lines := []string{}
	switch {
	case end.State == sidecar.QuotaPlanEndStateDeleted:
		return []string{"plan:       ended. What was stored with URnetwork has been deleted."}
	case end.State == sidecar.QuotaPlanEndStateMoving:
		return []string{"plan:       ended. Your storage is moving to a device of yours. Nothing is deleted meanwhile."}
	case end.State != sidecar.QuotaPlanEndStateKept || end.DeleteTime == nil:
		lines = append(lines, "plan:       ended. URnetwork still has what you stored. No day is set for deleting it, and we'll email you before one is.")
	case !now.Before(*end.DeleteTime):
		lines = append(lines, "plan:       ended. The last day has come. URnetwork can delete what you stored at any moment.")
	default:
		left := int64((end.DeleteTime.Sub(now)-1)/(24*time.Hour)) + 1
		days := fmt.Sprintf("%d days left", left)
		if left == 1 {
			days = "1 day left"
		}
		lines = append(lines, fmt.Sprintf("plan:       ended. URnetwork keeps what you stored until %s (%s). Then it's deleted for good.",
			end.DeleteTime.UTC().Format("Jan 2, 2006"), days))
	}
	lines = append(lines, "            "+urStorageEndWhat, "            "+urStorageEndReadOnly)
	if state.CanMoveHome {
		lines = append(lines, "            To keep it on this computer: ur storage home")
	}
	return append(lines, "            To save it as files: ur takeout. To choose a plan: ur compute plan")
}

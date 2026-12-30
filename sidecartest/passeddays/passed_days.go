//go:build sidecar_alone_days && linux && (amd64 || arm64)

// Package passeddays lets days pass for the programs of the sdk's one-app journeys (sdk's cgo/alone/). A recovery code counts
// after 72 hours, on our server for a paid plan and on the person's own device for the free one. The machine's clock can't be
// moved for that, so each program of a journey, the server and the apps alike, reads its wall clock here with the days that
// have passed. It is the machine's clock that is ahead: nothing in an app is told or replaced, no wait is shortened, and a
// journey sets it for the server and every app that starts from then on together.
//
// No released program has it: a program is built with the tag sidecar_alone_days and linked with -checklinkname=0, since this
// is the runtime's own way to the kernel's clock.
package passeddays

import (
	"os"
	"strconv"
	"sync/atomic"
	"time"
	_ "unsafe"
)

// How many seconds have passed as a program starts.
const passedEnv = "URNETWORK_ALONE_PASSED_SECONDS"

// read by passed_days_amd64.s and passed_days_arm64.s
var (
	passed    int64
	kernelNow uintptr
)

//go:linkname vdsoClockgettimeSym runtime.vdsoClockgettimeSym
var vdsoClockgettimeSym uintptr

func passedNow()
func passedNowAddress() uintptr

func init() {
	if vdsoClockgettimeSym == 0 {
		panic("this machine has no clock_gettime to read")
	}
	kernelNow = vdsoClockgettimeSym
	vdsoClockgettimeSym = passedNowAddress()
	if seconds, err := strconv.ParseInt(os.Getenv(passedEnv), 10, 64); err == nil {
		Pass(time.Duration(seconds) * time.Second)
	}
}

// Time passes, for this program.
func Pass(duration time.Duration) {
	atomic.AddInt64(&passed, int64(duration/time.Second))
}

// How much has passed.
func Passed() time.Duration {
	return time.Duration(atomic.LoadInt64(&passed)) * time.Second
}

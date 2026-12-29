//go:build !(linux && (arm64 || amd64))

package computer

import (
	"fmt"
	"os"
	"runtime"
)

func supported() error {
	return fmt.Errorf("%w: it takes Linux on arm64 or amd64, and this is %s on %s", ErrUnsupported, runtime.GOOS, runtime.GOARCH)
}

func reserve(*os.File, int64) error {
	return supported()
}

func (self *Computer) supervise(process *Process, start *launch, started chan<- error) {
	started <- supported()
	close(process.exited)
}

func (self *Process) interrupt() {}

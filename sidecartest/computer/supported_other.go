//go:build !(linux && arm64)

package computer

import (
	"fmt"
	"runtime"
)

func supported() error {
	return fmt.Errorf("%w: it takes Linux on arm64, and this is %s on %s", ErrUnsupported, runtime.GOOS, runtime.GOARCH)
}

func (self *Computer) supervise(process *Process, start *launch, started chan<- error) {
	started <- supported()
	close(process.exited)
}

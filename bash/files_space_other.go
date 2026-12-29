//go:build !(darwin || linux)

package bash

import "os"

func diskSpace(*os.Root) (total int64, free int64, err error) { return 0, 0, ErrUnsupported }

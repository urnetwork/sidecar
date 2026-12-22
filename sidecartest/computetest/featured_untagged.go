//go:build !sidecar_testhooks && !js

// The untagged build's side of featured_testhooks.go, where the package has no seam to read a test's list.

package computetest

import (
	"errors"
)

// Install was called in a build without sidecar_testhooks.
var ErrFakeFeaturedUnlinked = errors.New("computetest: a featured release is installed only under sidecar_testhooks")

// Answers ErrFakeFeaturedUnlinked.
func (self *FakeFeaturedRelease) Install() (restore func(), err error) {
	return func() {}, ErrFakeFeaturedUnlinked
}

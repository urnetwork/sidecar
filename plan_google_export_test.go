//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The Google plan's fixture machine and desktop driver, for the tests outside the package.

import "context"

// The machine the in-package fixture makes, for a test outside the package. It installs no link, and the release gate
// stays as it is.
func NewGooglePlanMachineForTest(ctx context.Context, args *GooglePlanMachineArgs) (*GooglePlanMachine, error) {
	return newGooglePlanMachine(ctx, args)
}

// The desktop's driver over a synthetic home, so that no test meets the person's own.
func NewGooglePlanDesktopForTest(binary, work, home string, codec GooglePlanCodec) GooglePlanRuntime {
	return &googlePlanDesktop{binary: binary, work: work, home: home, codec: codec, maxBytes: DefaultGooglePlanSettings().FrameMaxByteCount}
}

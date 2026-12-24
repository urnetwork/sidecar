//go:build !js

package vole

func defaultYield() func() {
	return nil
}

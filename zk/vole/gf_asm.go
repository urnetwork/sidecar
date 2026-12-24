//go:build (amd64 || arm64) && !purego

package vole

import (
	"runtime"

	"golang.org/x/sys/cpu"
)

// The carryless multiply: PCLMULQDQ on amd64, PMULL on arm64. Both are constant time.
var hardwareMul = (runtime.GOARCH == "amd64" && cpu.X86.HasPCLMULQDQ) || (runtime.GOARCH == "arm64" && cpu.ARM64.HasPMULL)

//go:noescape
func mulAsm(out, a, b *gf)

func mul(a, b gf) gf {
	if !hardwareMul {
		return mulSoft(a, b)
	}
	var out gf
	mulAsm(&out, &a, &b)
	return out
}

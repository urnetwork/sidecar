//go:build !(amd64 || arm64) || purego

package vole

// No carryless multiply here (wasm, other architectures, or the purego tag): products are mulSoft's, and the verifier's
// products by a public element use tables.
const hardwareMul = false

func mul(a, b gf) gf {
	return mulSoft(a, b)
}

//go:build !purego

#include "textflag.h"

// func mulAsm(out, a, b *gf)
TEXT ·mulAsm(SB), NOSPLIT, $0-24
	MOVQ out+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	MOVOU (SI), X0
	MOVOU (DX), X1
	MOVOU X0, X2
	PCLMULQDQ $0x00, X1, X2 // lo*lo
	MOVOU X0, X3
	PCLMULQDQ $0x11, X1, X3 // hi*hi
	MOVOU X0, X4
	PCLMULQDQ $0x10, X1, X4
	MOVOU X0, X5
	PCLMULQDQ $0x01, X1, X5
	PXOR X5, X4
	MOVOU X4, X5
	PSLLDQ $8, X4
	PSRLDQ $8, X5
	PXOR X4, X2 // z0,z1
	PXOR X5, X3 // z2,z3
	// fold by 0x87
	MOVQ $0x87, AX
	MOVQ AX, X6
	MOVOU X3, X7
	PCLMULQDQ $0x01, X6, X7 // z3 * 0x87 -> at x^64
	MOVOU X7, X8
	PSLLDQ $8, X7
	PSRLDQ $8, X8
	PXOR X7, X2
	PXOR X8, X3
	PCLMULQDQ $0x00, X6, X3 // z2 * 0x87
	PXOR X3, X2
	MOVOU X2, (DI)
	RET

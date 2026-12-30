//go:build sidecar_alone_days && linux

#include "textflag.h"

// int clock_gettime(clockid_t clock, struct timespec *now), as the runtime calls it, on its system stack.
TEXT ·passedNow(SB),NOSPLIT|NOFRAME,$0
	SUB	$32, RSP	// the callee wants 16 byte alignment
	STP	(R0, R1), 0(RSP)
	MOVD	LR, 16(RSP)
	MOVD	·kernelNow(SB), R2
	BL	(R2)
	MOVD	16(RSP), LR
	LDP	0(RSP), (R3, R1)
	ADD	$32, RSP
	CBNZW	R3, done	// CLOCK_REALTIME is 0
	MOVD	·passed(SB), R2
	MOVD	0(R1), R3
	ADD	R2, R3
	MOVD	R3, 0(R1)
done:
	RET

TEXT ·passedNowAddress(SB),NOSPLIT,$0-8
	MOVD	$·passedNow(SB), R0
	MOVD	R0, ret+0(FP)
	RET

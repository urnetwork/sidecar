//go:build sidecar_alone_days && linux

#include "textflag.h"

// int clock_gettime(clockid_t clock, struct timespec *now), as the runtime calls it, on its system stack.
TEXT ·passedNow(SB),NOSPLIT|NOFRAME,$0
	PUSHQ	DI
	PUSHQ	SI
	SUBQ	$8, SP	// the callee wants 16 byte alignment
	MOVQ	·kernelNow(SB), AX
	CALL	AX
	ADDQ	$8, SP
	POPQ	SI
	POPQ	DI
	CMPL	DI, $0	// CLOCK_REALTIME
	JNE	done
	MOVQ	·passed(SB), CX
	ADDQ	CX, 0(SI)
done:
	RET

TEXT ·passedNowAddress(SB),NOSPLIT,$0-8
	LEAQ	·passedNow(SB), AX
	MOVQ	AX, ret+0(FP)
	RET

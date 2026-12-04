// 11.12's Migration's two refusals (owner decision 816; storage-wire): each answers 409, MOVED a final code a moved
// repo's tombstone settles for good, and MOVING one that refuses nothing, so a write queue retries the same statement,
// at the destination or, after an abort, at the source; neither is ever recorded in a head.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestEvsRefusalMigrationCodes(t *testing.T) {
	cases := []struct {
		code           protocol.EvsRefusalCode
		refusesNothing bool
	}{
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, refusesNothing: false},
		{code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, refusesNothing: true},
	}
	statementSha256 := sha256.Sum256([]byte("statement"))
	for _, c := range cases {
		if status, ok := EvsRefusalStatus(c.code); !ok || status != 409 {
			t.Errorf("%s answers %d, %v", c.code, status, ok)
		}
		if EvsRefusalRecordable(c.code) {
			t.Errorf("%s is recordable", c.code)
		}
		if EvsRefusalRefusesNothing(c.code) != c.refusesNothing {
			t.Errorf("%s refuses nothing: %v", c.code, EvsRefusalRefusesNothing(c.code))
		}
		if _, err := NewEvsRefusal(evsTestId("push"), statementSha256, c.code, 1000); !errors.Is(err, ErrEvsRefusalInvalid) {
			t.Errorf("%s recorded in a head: %v", c.code, err)
		}
	}
}

//go:build !sidecar_http

package sidecar

import (
	"testing"

	"github.com/urnetwork/connect"
)

// connect's reader, which the server and the clients use, takes the texts that ParseId does.
func TestParseIdReadsConnectsTexts(t *testing.T) {
	checkIdReader(t, "connect.ParseId", func(text string) (Id, error) {
		id, err := connect.ParseId(text)
		return Id(id), err
	})
	checkIdReader(t, "connect.Id's JSON", func(text string) (Id, error) {
		id := connect.Id{}
		err := id.UnmarshalJSON([]byte(`"` + text + `"`))
		return Id(id), err
	})
}

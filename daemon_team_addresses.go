//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
)

// By member id, the address that a person was shown for each other person, "" for one without. In JSON its names are the
// ids as text, which encoding/json makes of no Id by itself.
type DaemonTeamAddresses map[Id]string

// The ids as text; null for no addresses.
func (self DaemonTeamAddresses) MarshalJSON() ([]byte, error) {
	if self == nil {
		return []byte("null"), nil
	}
	texts := make(map[string]string, len(self))
	for id, address := range self {
		texts[id.String()] = address
	}
	return json.Marshal(texts)
}

// Refuses a name that is no id, and one person named twice in two spellings.
func (self *DaemonTeamAddresses) UnmarshalJSON(src []byte) error {
	texts := map[string]string(nil)
	if err := json.Unmarshal(src, &texts); err != nil || texts == nil {
		*self = nil
		return err
	}
	addresses := make(DaemonTeamAddresses, len(texts))
	for text, address := range texts {
		id, err := ParseId(text)
		if err != nil {
			return err
		}
		if _, twice := addresses[id]; twice {
			return errors.New("a person named twice")
		}
		addresses[id] = address
	}
	*self = addresses
	return nil
}

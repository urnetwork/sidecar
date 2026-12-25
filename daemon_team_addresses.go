//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

package sidecar

import "encoding/json"

// By member id, the address that a person was shown for each other person, "" for one without. In JSON its names are the
// ids as text, which encoding/json makes of no Id by itself.
type DaemonTeamAddresses map[Id]string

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
		addresses[id] = address
	}
	*self = addresses
	return nil
}

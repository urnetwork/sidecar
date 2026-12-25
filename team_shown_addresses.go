package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
)

// By member id, the address that a page showed for each person, as the daemon's calls carry it. JSON writes no Id as an
// object's name, so a plain map with these keys fails at both ends.
type TeamShownAddresses map[Id]string

func (self TeamShownAddresses) MarshalJSON() ([]byte, error) {
	named := make(map[string]string, len(self))
	for memberId, address := range self {
		named[memberId.String()] = address
	}
	return json.Marshal(named)
}

// Refuses a name that is no id, and one person named twice in two spellings.
func (self *TeamShownAddresses) UnmarshalJSON(src []byte) error {
	named := map[string]string{}
	if err := json.Unmarshal(src, &named); err != nil {
		return err
	}
	addresses := make(TeamShownAddresses, len(named))
	for name, address := range named {
		memberId, err := ParseId(name)
		if err != nil {
			return fmt.Errorf("a person's id: %w", err)
		}
		if _, twice := addresses[memberId]; twice {
			return errors.New("a person named twice")
		}
		addresses[memberId] = address
	}
	*self = addresses
	return nil
}

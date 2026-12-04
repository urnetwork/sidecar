//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// The connection metadata shown on the member's own device (DESIGN-COMPUTE §15.3, §25.6).
type ConnectionStatus struct {
	Label   string          `json:"label"`
	Service string          `json:"service"`
	Account string          `json:"account"`
	State   ConnectionState `json:"state"`
	// The chosen features, with their grants evaluated for this platform under the current definition.
	Features []ConnectionFeature `json:"features"`
	// The scopes recorded for the connection.
	Scopes []string `json:"scopes"`
}

// Shows the verified connection records of the member who consented to this device. Reads the same owner-bound
// repos as ConnectionStore.List and keeps their order. The result contains display metadata only.
func (self *Sidecar) ConnectionStatuses(ctx context.Context) ([]ConnectionStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.ConnectionStore()
	if err != nil {
		return nil, err
	}
	me, memberId, err := store.member(false)
	if err != nil {
		return nil, err
	}
	entries, err := store.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	statuses := make([]ConnectionStatus, 0, len(entries))
	for _, entry := range entries {
		connection := entry.Connection
		if connection.State == ConnectionStateRemoved {
			continue
		}
		definition, err := store.Definition(connection)
		if err != nil && !errors.Is(err, ErrConnectionService) {
			return nil, err
		}
		status := ConnectionStatus{
			Label:    connection.Label,
			Service:  connection.Service.Id,
			Account:  connection.Account.Name,
			State:    connection.State,
			Features: make([]ConnectionFeature, 0, len(connection.Features)),
			Scopes:   append([]string{}, connection.Scopes...),
		}
		for _, feature := range connection.Features {
			status.Features = append(status.Features, ConnectionFeature{
				Name: feature.Name,
				On:   connection.FeatureOnFor(definition, feature.Name, me.Platform),
			})
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}

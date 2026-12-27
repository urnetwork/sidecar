//go:build !ios_extension && !sidecar_http

package sidecar

// The places that providers are in, for the MCP tool providerLocations: api's public search, asked without the sidecar's
// token as every provider route is (api_exit_locations.go), so the answer is the one anyone gets.

import (
	"context"
	"net/http"
)

// One place, as POST /network/find-provider-locations answers it.
type ProviderLocation struct {
	LocationId    Id     `json:"location_id"`
	LocationType  string `json:"location_type"`
	Name          string `json:"name"`
	ProviderCount int    `json:"provider_count"`
	MatchDistance int    `json:"match_distance"`
	Stable        bool   `json:"stable"`
	StrongPrivacy bool   `json:"strong_privacy"`
}

// The places whose names are near query, or the countries for "".
func (self *Sidecar) ProviderLocations(ctx context.Context, query string) ([]*ProviderLocation, error) {
	result := struct {
		Locations []*ProviderLocation `json:"locations"`
	}{}
	api := self.computeApi()
	err := api.sendJson(ctx, &sidecarApiRequest{
		route: "POST /network/find-provider-locations", operation: "find_provider_locations",
		method: http.MethodPost, url: api.settings.ApiUrl + "/network/find-provider-locations",
	}, map[string]string{"query": query}, &result)
	if err != nil {
		return nil, err
	}
	locations := make([]*ProviderLocation, 0, len(result.Locations))
	for _, location := range result.Locations {
		if location != nil && location.LocationId != (Id{}) {
			locations = append(locations, location)
		}
	}
	return locations, nil
}

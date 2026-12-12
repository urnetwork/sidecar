//go:build !ios_extension

package sidecar

import "strings"

const (
	EvsMigrationPathMapKeyPrefix = "migrate-pmap/"
	EvsMovedRefreshKeyPrefix     = "reseed-update/"
)

// Reports whether key belongs to the portable store. The private migration families
// hold intermediate transfer state tied to a particular holder and arrival.
func EvsStoreObjectExportable(key string) bool {
	return !strings.HasPrefix(key, EvsMigrationPathMapKeyPrefix) && !strings.HasPrefix(key, EvsMovedRefreshKeyPrefix)
}

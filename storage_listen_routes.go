//go:build !sidecar_http && !ios_extension

// evs/store's access matrix (§11.13.1's caller rows, D-EVS-74; STORAGE-814 section 3) and the Sidecar's own routes on
// it. The service's route table applies it on every request after classifying the caller at the store's tip
// (storage_service.go's ServeHTTP); this file names it and takes the Sidecar's routes:
//
//	/evs/v1/, /gkm/          StorageRouteScoped        an admitted peer by its scopes; an unadmitted one its own
//	                                                   member's recovery wraps at gkm alone
//	/network/config/         StorageRoutePreAdmission  admitted or unadmitted, or a paired joiner's projection
//	                                                   and own signed full admission alone
//	/sidecar/signing-key/    StorageRoutePreAdmission  as the log's projection: a key its rows name by hash
//	POST /evs/v1/store/pair  StorageRoutePairing       any client of the network, a paired device's unpair and reach
//	/mail/v1/remote/         StorageRoutePairedMail    a device paired with the mail receiver's island
//	POST /evs/v1/store/migrate StorageRouteDriver      an admitted peer, which the Sidecar's route judges a
//	                                                   migration's driver (storage_migrate_remote.go)
//	anything else            404
//
// Handle takes only the Sidecar's own routes, its pairing route, its migration driver's route and remote mail, never
// the keyless service's: evs's, gkm's and the log's prefixes are the service's, so a pattern under them is refused,
// the pairing and driver routes excepted.

package sidecar

import (
	"errors"
	"net/http"
	"strings"
)

// The pairing route and remote mail's prefix (§7.9's pair row, §15.4).
const (
	StorageStorePairRoute    = "/evs/v1/store/pair"
	StorageRemoteMailPrefix  = "/mail/v1/remote/"
	storageListenRouteMethod = http.MethodPost
)

// A pattern the keyless service owns, or an access its route does not take.
var ErrStorageRouteRefused = errors.New("storage route refused")

// The prefixes the keyless service owns.
var storageServicePrefixes = []string{"/evs/v1/", "/gkm/", "/network/config/", storageSigningKeyRoutePrefix}

// Takes one of the Sidecar's own routes on the held store: the pairing route under StorageRoutePairing, or a path
// under remote mail's prefix under StorageRoutePairedMail, or any other path outside the service's prefixes. The
// pairing route answers POST alone.
func (self *StorageListener) Handle(pattern string, access StorageRouteAccess, handler http.Handler) error {
	if handler == nil {
		return ErrStorageRouteRefused
	}
	switch {
	case pattern == StorageStorePairRoute:
		if access != StorageRoutePairing {
			return ErrStorageRouteRefused
		}
		pair := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != storageListenRouteMethod {
				w.Header().Set("Allow", storageListenRouteMethod)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			pair.ServeHTTP(w, request)
		})
	case pattern == StorageStoreMigrateRoute:
		if access != StorageRouteDriver {
			return ErrStorageRouteRefused
		}
		migrate := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != storageListenRouteMethod {
				w.Header().Set("Allow", storageListenRouteMethod)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			migrate.ServeHTTP(w, request)
		})
	case strings.HasPrefix(pattern, StorageRemoteMailPrefix):
		if access != StorageRoutePairedMail {
			return ErrStorageRouteRefused
		}
	default:
		for _, prefix := range storageServicePrefixes {
			if strings.HasPrefix(pattern, prefix) || pattern+"/" == prefix {
				return ErrStorageRouteRefused
			}
		}
	}
	return self.service.Mount(pattern, access, handler)
}

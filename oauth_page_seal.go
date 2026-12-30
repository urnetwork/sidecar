//go:build !ios_extension && !sidecar_http

// Only a member Worker's enrolled device can open a purpose-specific page
// sealer (QD-2038). Neither a bare JavaScript build nor a value valid on
// several platforms implies page eligibility.
package sidecar

// The platform is an ask, never the platform assigned to a secret.
const DeviceSealPlatformPage DeviceSealPlatform = "page"

// A keeper checks a Worker request against the parsed record before asking
// gkm for its key. An unrelated secret record is never sent to a Worker.
func pageCanAsk(record DeviceSealRecord) bool {
	if key, ok := record.(*ProviderKeyRecord); ok {
		return key != nil && providerKeyPagePurpose(key.Key)
	}
	if key, ok := record.(*GitHostKeyRecord); ok {
		return key != nil && gitHostKeyPagePurpose(key.Key)
	}
	if key, ok := record.(*redactionKeyRecord); ok {
		return key.pageCanAsk()
	}
	connection, ok := record.(*Connection)
	if !ok || connection == nil || connection.checkSealed() != nil {
		return false
	}
	switch connection.Kind {
	case ConnectionKindPlan:
		return connection.Plan != nil
	case ConnectionKindService:
		return connection.Service != nil && connection.Plan == nil
	}
	return false
}

// Narrower than a platform grant. A page caller needs a scoped sealer as
// well as a secret whose purpose can be used on this particular surface.
func (self *DeviceSealer) serves(secret *DeviceSealedSecret, device DeviceSealPlatform) bool {
	if device == DeviceSealPlatformPage {
		return self.pagePurpose != nil && secret != nil && self.pagePurpose(secret)
	}
	return secret.Platform.Serves(device)
}

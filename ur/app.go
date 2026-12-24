package ur

import "context"

// The Go app and the place it runs in.
type AppInfo struct {
	// the person's name for it, which is its source folder's
	Name string `json:"name"`
	// the SHA-256 of its file, which its permissions belong to, in hex
	Sha256 string `json:"sha256"`
	// this device's name in the person's network
	Device string `json:"device"`
	// false in a browser, where ListenTls answers ErrCannotListen
	CanListen bool `json:"canListen"`
	// what the app's bridge speaks, at least BridgeVersion
	BridgeVersion int `json:"bridgeVersion"`
}

// Asks for no permission.
func Info(ctx context.Context) (*AppInfo, error) {
	info := &AppInfo{}
	if _, err := callHost(ctx, "app.info", importedAppInfo, "", &struct{}{}, nil, info); err != nil {
		return nil, err
	}
	return info, nil
}

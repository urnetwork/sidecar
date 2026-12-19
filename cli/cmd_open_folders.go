// A desktop may also offer replayable native notifications. Other
// platforms use the daemon's ordinary file watcher and repair scans.
package main

import "github.com/urnetwork/sidecar"

// Installed at process start before the first daemon opens a network.
var urFileFolderNative sidecar.FileFolderEventSource

//go:build !wasip1

// Outside of a Go app: a program that imports ur builds and vets anywhere, and each call answers ErrNotGoApp, before any
// of these is reached.

package ur

var inGoApp = false

func importedAppInfo(id uint32, request []byte)   {}
func importedAppCancel(id uint32, request []byte) {}
func importedTlsListen(id uint32, request []byte) {}
func importedTlsAccept(id uint32, request []byte) {}
func importedTlsRead(id uint32, request []byte)   {}
func importedTlsWrite(id uint32, request []byte)  {}
func importedTlsClose(id uint32, request []byte)  {}
func importedEvsRead(id uint32, request []byte)   {}
func importedEvsList(id uint32, request []byte)   {}
func importedEvsWrite(id uint32, request []byte)  {}
func importedEvsRemove(id uint32, request []byte) {}
func importedMailSend(id uint32, request []byte)  {}

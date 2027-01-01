package cli

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// The keys that name the native host, in a place of the test's own in the person's registry.
func TestNativeHostRegistryOnWindows(t *testing.T) {
	root := fmt.Sprintf(`Software\URnetwork-test-%d`, os.Getpid())
	path := root + `\NativeMessagingHosts\` + nativeHostName
	t.Cleanup(func() {
		for _, left := range []string{path, root + `\NativeMessagingHosts`, root} {
			registry.DeleteKey(registry.CURRENT_USER, left)
		}
	})
	keys := urWindowsRegistry{}
	for _, manifest := range []string{`C:\one.json`, `C:\two.json`} {
		if err := keys.setDefault(path, manifest); err != nil {
			t.Fatal(err)
		}
		key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		value, kind, err := key.GetStringValue("")
		key.Close()
		if err != nil || value != manifest || kind != registry.SZ {
			t.Errorf("the default value is %q of kind %d, %v", value, kind, err)
		}
	}
	for range 2 {
		// the second time it is gone, which is no error
		if err := keys.remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE); !errors.Is(err, registry.ErrNotExist) {
		key.Close()
		t.Errorf("the key outlived its removal: %v", err)
	}
}

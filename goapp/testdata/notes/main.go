// A Go app of several packages with embedded files. It prints what the linker put into it, and where a call came from.
package main

import (
	"embed"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"

	"notes.example/app/store"
)

//go:embed text/*.txt all:text/more
var texts embed.FS

func main() {
	for _, name := range []string{"text/one.txt", "text/more/_two.txt"} {
		content, err := texts.ReadFile(name)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Printf("%s: %s", name, content)
	}
	_, file, line, _ := runtime.Caller(0)
	fmt.Println(file, line)
	file, line = store.Where()
	fmt.Println(file, line)
	info, ok := debug.ReadBuildInfo()
	if !ok {
		fmt.Println("no build information")
		os.Exit(1)
	}
	fmt.Println(info.GoVersion, info.Path, info.Main.Path, info.Main.Version)
	fmt.Println(runtime.GOOS, runtime.GOARCH, runtime.Version())
	for _, setting := range info.Settings {
		if setting.Key == "DefaultGODEBUG" {
			fmt.Println(setting.Value)
		}
	}
}

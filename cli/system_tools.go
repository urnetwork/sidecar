// The system's programs that ur starts: for a step as root, for a check that such a step rests on, and for the daemon's
// unit.
//
//	which  each name on this system's list and no other, by its full path: in the first of the system's own folders where it
//	       is a file that only root can change. No PATH is asked
//	how    in an environment of fixed words. Of this process's own variables it gets those alone that its caller names
//	shown  a step has its full paths before the person reads it, so what runs is what was shown

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

var urSystemToolNames = map[string][]string{
	"darwin": {"chmod", "codesign", "launchctl", "mkdir", "mv", "rm", "ssh", "sudo", "tee"},
	"linux": {"apt-get", "chmod", "cp", "dnf", "dpkg", "dpkg-query", "install", "ln", "loginctl", "mv", "pacman", "rm", "rpm",
		"ssh", "sudo", "systemctl", "tar", "tee", "true"},
	"windows": {"schtasks"},
}

// The variables by which systemctl --user, and ur itself, find what is the person's.
var urPersonVariables = []string{"HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}

type urSystemTools struct {
	names   []string
	folders []string
	// Refuses a file that others than root can change. fs.ErrNotExist where there is none.
	check       func(path string) error
	environment []string
}

// This system's. A test has stand-ins in their place.
var urTools = &urSystemTools{
	names: urSystemToolNames[runtime.GOOS], folders: urSystemToolFolders(), check: urSystemToolCheck, environment: urSystemToolEnvironment(),
}

// The full path of the tool name.
func (self *urSystemTools) path(name string) (string, error) {
	if !slices.Contains(self.names, name) {
		return "", fmt.Errorf("%s is no program of the system that ur starts", name)
	}
	refused := error(nil)
	for _, folder := range self.folders {
		path := filepath.Join(folder, name+urSystemToolSuffix)
		err := self.check(path)
		if err == nil {
			return path, nil
		}
		if refused == nil && !os.IsNotExist(err) {
			refused = err
		}
	}
	if refused != nil {
		return "", refused
	}
	return "", fmt.Errorf("this system has no %s in %s", name, strings.Join(self.folders, ", "))
}

// Puts each command's full path in the place of its name.
func (self *urSystemTools) full(commands ...[]string) error {
	for _, command := range commands {
		path, err := self.path(command[0])
		if err != nil {
			return err
		}
		command[0] = path
	}
	return nil
}

// The command argv, begun with a full path or the name of a tool, with this process's variables own.
func (self *urSystemTools) command(ctx context.Context, argv []string, own ...string) (*exec.Cmd, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("no command")
	}
	path := argv[0]
	if !filepath.IsAbs(path) {
		found, err := self.path(path)
		if err != nil {
			return nil, err
		}
		path = found
	}
	command := exec.CommandContext(ctx, path, argv[1:]...)
	command.Env = slices.Clone(self.environment)
	for _, name := range own {
		if value, ok := os.LookupEnv(name); ok {
			command.Env = append(command.Env, name+"="+value)
		}
	}
	return command, nil
}

package bench

import (
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// The set that ships. Nothing of bench/check or bench/openings is embedded anywhere.
//
//go:embed tuning/*.txt
var tuningFiles embed.FS

// The most a set may take, so it stays small in every build that carries it.
const setByteCount = 2 << 20

// The tasks of one folder, and the name a result gives them.
type Set struct {
	// The newest task's date.
	Date string
	// Over each file's name and bytes, in the names' order.
	Sha256 string
	// In the names' order.
	Tasks []*Task
}

// The tasks a person tunes on, as this build holds them.
func Tuning() (*Set, error) {
	return ReadSet(tuningFiles, "tuning")
}

// Reads the tasks in directory. Only a folder of tuning tasks is read: a file marked for URnetwork's own checks is
// refused by its missing kind, and bench/check by its name.
func ReadSet(files fs.FS, directory string) (*Set, error) {
	if path.Base(directory) == "check" {
		return nil, fmt.Errorf("%w: a tuning never reads the tasks it is checked on", ErrTask)
	}
	return readSet(files, directory)
}

// ReadSet for URnetwork's own repeat of a sent result (§55.8), which alone reads the tasks it is checked on.
func ReadCheckSet(files fs.FS, directory string) (*Set, error) {
	return readSet(files, directory)
}

// The tasks in directory, each sound and named by its id.
func readSet(files fs.FS, directory string) (*Set, error) {
	names, err := fs.Glob(files, path.Join(directory, "*.txt"))
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	set := &Set{}
	digest := sha256.New()
	size := 0
	for _, name := range names {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		task, err := ReadTask(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if path.Base(name) != task.Id+".txt" {
			return nil, fmt.Errorf("%w: %s holds %s", ErrTask, name, task.Id)
		}
		for _, part := range [][]byte{[]byte(path.Base(name)), data} {
			var length [8]byte
			binary.BigEndian.PutUint64(length[:], uint64(len(part)))
			digest.Write(length[:])
			digest.Write(part)
		}
		size += len(data)
		set.Date = max(set.Date, task.Date)
		set.Tasks = append(set.Tasks, task)
	}
	if len(set.Tasks) == 0 || setByteCount < size {
		return nil, fmt.Errorf("%w: %d tasks in %d bytes", ErrTask, len(set.Tasks), size)
	}
	set.Sha256 = hex.EncodeToString(digest.Sum(nil))
	return set, nil
}

// One task of each kind to choose settings with, and the rest to judge them on. The first of a kind chooses.
func (self *Set) Split() ([]*Task, []*Task) {
	choose, judge := []*Task{}, []*Task{}
	seen := map[string]bool{}
	for _, task := range self.Tasks {
		if seen[task.Kind] {
			judge = append(judge, task)
			continue
		}
		seen[task.Kind] = true
		choose = append(choose, task)
	}
	return choose, judge
}

// The task of an id, or nil.
func (self *Set) Task(id string) *Task {
	index, ok := slices.BinarySearchFunc(self.Tasks, id, func(task *Task, id string) int {
		return strings.Compare(task.Id+".txt", id+".txt")
	})
	if !ok {
		return nil
	}
	return self.Tasks[index]
}

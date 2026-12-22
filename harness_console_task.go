//go:build !ios_extension && !sidecar_http

// The type of run a person last chose in this device's console. Each device keeps its own (DESIGN-COMPUTE §40.6): it is
// sealed here, never synced to the person's other devices and never sent.
package sidecar

import "io"

const (
	harnessConsoleDirectory = "console"
	harnessConsoleTaskFile  = "task"
)

// HarnessConsoleTask is the type a console's next session starts on. It is "" where none was chosen here, and where
// what is kept can't be read or is no type, which leaves the ordinary default, Chat.
func (self *Sidecar) HarnessConsoleTask() PickerTask {
	store, err := self.LocalStore().Directory(harnessConsoleDirectory, harnessConsoleDirectory)
	if err != nil {
		return ""
	}
	reader, err := store.Open(harnessConsoleTaskFile)
	if err != nil {
		return ""
	}
	defer reader.Close()
	longest := 0
	for _, task := range PickerTasks() {
		longest = max(longest, len(task))
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(longest)+1))
	task := PickerTask(data)
	if err != nil || len(data) > longest || task.Label() == "" {
		return ""
	}
	return task
}

// SaveHarnessConsoleTask keeps the type a console was left on. "" keeps the one before. It takes a type alone: no draft,
// prompt, pick or agent id is kept with it.
func (self *Sidecar) SaveHarnessConsoleTask(task PickerTask) error {
	if task == "" {
		return nil
	}
	if task.Label() == "" {
		return ErrModelsKeyInvalid
	}
	store, err := self.LocalStore().Directory(harnessConsoleDirectory, harnessConsoleDirectory)
	if err != nil {
		return err
	}
	writer, err := store.Create(harnessConsoleTaskFile)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte(task)); err != nil {
		return err
	}
	return writer.Commit()
}

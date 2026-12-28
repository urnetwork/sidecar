//go:build !ios_extension

// Bringing an export or a takeout back into the storage in use (§11.13.1's export paragraphs; owner decision 1593), as a
// person sees it. storage_bring_back.go runs it.
//
//	pick     the folder of an export or of a takeout, or the .tar and .zip files one was saved as
//	check    all of it is read and checked, and nothing is written
//	words    an export of another storage opens with the 12 words it was made under. One of this storage, and a
//	         takeout, need none
//	choose   what it holds against what is here, a line each. Everything that is missing here is chosen
//	bring    what was chosen comes in beside what is here: nothing here is overwritten. What is the same already is left out
//
// What was erased since the export was made is marked, and isn't chosen: it comes back only by the person's own tick.

package sidecar

// Where bringing back stands (StorageBringBackPage.Stage).
type StorageBringBackStage string

const (
	// nothing is picked
	StorageBringBackPick StorageBringBackStage = "pick"
	// it is read and checked
	StorageBringBackChecking StorageBringBackStage = "checking"
	// the 12 words open it
	StorageBringBackWords StorageBringBackStage = "words"
	// the words let this device in there after some days (AdmitsAtMs)
	StorageBringBackLetIn StorageBringBackStage = "let_in"
	// what it holds is compared with what is here
	StorageBringBackComparing StorageBringBackStage = "comparing"
	StorageBringBackChoose    StorageBringBackStage = "choose"
	StorageBringBackBringing  StorageBringBackStage = "bringing"
	StorageBringBackDone      StorageBringBackStage = "done"
	// this device can't bring anything in: its own storage isn't open, or a move isn't done
	StorageBringBackBusy StorageBringBackStage = "busy"
)

// What was picked (StorageBringBackPage.SourceKind).
const (
	StorageBringBackExport  = "export"
	StorageBringBackTakeout = "takeout"
)

// How one thing of the picked files stands against the storage (StorageBringBackPart.State).
const (
	// nothing of it is here
	StorageBringBackMissing = "missing"
	// some of it isn't here, or not as it is there
	StorageBringBackDiffers = "differs"
	// all of it is here
	StorageBringBackSame = "same"
	// it was erased here since
	StorageBringBackErased = "erased"
	// it is another member's, or can't be read
	StorageBringBackClosed = "closed"
)

// Why the last step did nothing (StorageBringBackPage.Error).
const (
	StorageBringBackErrorNone = ""
	// neither an export nor a takeout, or files are missing or damaged
	StorageBringBackErrorFiles  = "files"
	StorageBringBackErrorFolder = "folder"
	// another network's
	StorageBringBackErrorNetwork   = "network"
	StorageBringBackErrorWords     = "words"
	StorageBringBackErrorRoom      = "room"
	StorageBringBackErrorRoomThere = "room_there"
	StorageBringBackErrorRules     = "rules"
	StorageBringBackErrorRetry     = "retry"
)

// One repository, mailbox or other part of the picked files.
type StorageBringBackPart struct {
	// names it to Choose, for as long as the page has these files
	Key  string `json:"key"`
	Kind string `json:"kind"`
	Name string `json:"name"`
	// a StorageBringBack state of a part
	State string `json:"state"`
	// what of it would come in: files, messages or entries, and their size
	Count     int64 `json:"count"`
	ByteCount int64 `json:"byte_count"`
	// all of it, as picked
	AllCount int64 `json:"all_count"`
	// what it is called here afterwards, "" where it goes on under its own name
	As        string `json:"as"`
	Chosen    bool   `json:"chosen"`
	CanChoose bool   `json:"can_choose"`
	// once it is being brought in
	DoneByteCount int64 `json:"done_byte_count"`
	Done          bool  `json:"done"`
	// a StorageStays* value, "" where it came in
	Stayed string `json:"stayed"`
}

// The page now.
type StorageBringBackPage struct {
	Stage      StorageBringBackStage `json:"stage"`
	SourceKind string                `json:"source_kind"`
	// when it was made, and by which device
	MadeAtMs   int64  `json:"made_at_ms"`
	DeviceName string `json:"device_name"`
	// the export is of the storage in use
	Own bool `json:"own"`
	// a newer app made it: what this one doesn't know is counted and stays out
	UnknownCount int64 `json:"unknown_count"`
	// how much of the storage didn't read on its disk when the export was made, so that it isn't in it, and what that is, at most
	// StorageCopyMissingNameMaxCount lines
	LeftOutCount int64                   `json:"left_out_count,omitempty"`
	LeftOut      []*StorageLeftOut       `json:"left_out,omitempty"`
	Parts        []*StorageBringBackPart `json:"parts"`
	AdmitsAtMs   int64                   `json:"admits_at_ms"`
	Progress     StorageBringProgress    `json:"progress"`
	Error        string                  `json:"error"`
	// the device that holds the network's storage, "" for our servers
	HolderName string `json:"holder_name"`
	// this device keeps a full copy that has what the storage doesn't: it can be picked in place of files
	CanPickCopy bool `json:"can_pick_copy,omitempty"`
	// what the choice needs where the storage is, and what is free there, -1 for not known
	NeedByteCount int64 `json:"need_byte_count"`
	FreeByteCount int64 `json:"free_byte_count"`
}

// What a person does on the page (StorageBringBackAct.Act).
const (
	// has what was picked checked, in place of anything picked before. Answers once that began
	StorageBringBackActCheck = "check"
	// the same with this device's own full copy, which has what the storage doesn't (StorageBringBackPage.CanPickCopy)
	StorageBringBackActCheckCopy = "check_copy"
	// opens it with the 12 words. Answers at its end
	StorageBringBackActOpen   = "open"
	StorageBringBackActChoose = "choose"
	// brings in what is chosen. Answers once that began
	StorageBringBackActBring = "bring"
	// ends the check, or stops the bringing: what came in stays
	StorageBringBackActCancel = "cancel"
	// lets go of what was picked
	StorageBringBackActGiveUp = "give_up"
	// the end was read
	StorageBringBackActSeen = "seen"
)

// One act of the page (Sidecar.ActOnStorageBringBack). It is the person's alone, confirmed.
type StorageBringBackAct struct {
	Act string `json:"act"`
	// what was picked: a path for ur daemon, else opened by the app
	Dir    string        `json:"dir,omitempty"`
	Folder StorageFolder `json:"-"`
	// lets go of Folder once nothing reads it, nil for one that needs none
	Close func()   `json:"-"`
	Keys  []string `json:"keys,omitempty"`
	On    bool     `json:"on,omitempty"`
	// the words for ur daemon, which clears them, else the code made of them, which the act erases
	Words []string      `json:"words,omitempty"`
	Code  *RecoveryCode `json:"-"`
}

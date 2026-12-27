//go:build !ios_extension

// Bringing this device's own storage into its network's, as a person sees it (§7.9's join and merge rows, §11.12's
// Migration; owner decision 1593, which replaces 1460 and 1473): one page from the first look to the end, and one yes.
//
//	looks    the network's storage is on another device, an enclave or our servers, and this device has one of its own
//	compare  the number that this device and the storage's show; the page says beside it what comes along
//	yes      "They match" is the yes to both: this device joins, and everything it holds follows. Nothing else is asked
//	         but a yes to readers, where a repository would be read by somebody who can't read it now
//	let in   where the storage doesn't know this device in full, a person lets it in there as any device
//	brings   storage_join_bring.go, which goes on by itself, over restarts too
//	no       nothing is joined, and the page offers the question again
//
// Every sentence, order and choice is the sdk's (sidecar_storage_join_view_controller.go).

package sidecar

// Where a join stands (StorageJoinPage.Stage).
type StorageJoinPageStage string

const (
	// this device uses its network's storage, or there is no other
	StorageJoinPageNone StorageJoinPageStage = ""
	// the network has a storage elsewhere, whose device isn't reached
	StorageJoinPageAway StorageJoinPageStage = "away"
	// it is read and checked
	StorageJoinPageLooking StorageJoinPageStage = "looking"
	// the person compares Number
	StorageJoinPageCompare StorageJoinPageStage = "compare"
	// nothing is to be compared, since both devices know each other: the person says yes
	StorageJoinPageAsk StorageJoinPageStage = "ask"
	// a person at a device of that storage lets this one in, and compares Number there
	StorageJoinPageLetIn StorageJoinPageStage = "let_in"
	// everything follows
	StorageJoinPageBringing StorageJoinPageStage = "bringing"
	// it is all there, or with SomeStays all but Stays
	StorageJoinPageDone StorageJoinPageStage = "done"
	// the person said no
	StorageJoinPageDeclined StorageJoinPageStage = "declined"
)

// What holds a storage (StorageJoinPage.HolderKind).
const (
	StorageHolderDevice  = "device"
	StorageHolderEnclave = "enclave"
	StorageHolderHosted  = "hosted"
)

// The join of this device's own storage to its network's, now.
type StorageJoinPage struct {
	Stage StorageJoinPageStage `json:"stage"`
	// the storage's holder, which StorageJoinAnswer names; nil for our servers'
	HolderId   *Id    `json:"holder_id,omitempty"`
	HolderName string `json:"holder_name"`
	HolderKind string `json:"holder_kind"`
	Number     string `json:"number"`

	// what this device holds of its own
	Parts     []*StorageBroughtPart `json:"parts"`
	ByteCount int64                 `json:"byte_count"`
	// known before the yes where the storage lets this device read that far, and else once it is let in
	Names   []*StorageBroughtName   `json:"names"`
	Readers []*StorageBroughtReader `json:"readers"`
	Stays   []*StorageStayed        `json:"stays"`
	// with StorageJoinPageDone: something of this device's isn't in the network's storage. SidecarStorageState.JoinStays is the
	// same answer, and nothing else says whether everything came
	SomeStays bool `json:"some_stays"`

	Progress StorageBringProgress `json:"progress"`
	// when everything had come, 0 before
	DoneAtMs int64 `json:"done_at_ms"`
}

// The person's answer to a join.
type StorageJoinAnswer struct {
	// the holder and the number the page showed; the holder nil for our servers' storage
	HolderId *Id    `json:"holder_id,omitempty"`
	Number   string `json:"number"`
	Yes      bool   `json:"yes"`
}

// What a person does on the page (StorageJoinAct.Act).
const (
	StorageJoinActAnswer = "answer"
	// the question that was answered with no is asked anew
	StorageJoinActAskAgain = "ask_again"
	// who could read RepoId there may, or it stays on this device
	StorageJoinActReaders = "readers"
	// the end was read. The page can be opened again while a repository stayed
	StorageJoinActSeen = "seen"
	// RepoId, which stayed, is tried again, or everything that stayed where it is nil. Who could read it there is asked anew
	StorageJoinActBring = "bring"
)

// One act of the page (Sidecar.ActOnStorageJoin). It is the person's alone, confirmed.
type StorageJoinAct struct {
	Act    string             `json:"act"`
	Answer *StorageJoinAnswer `json:"answer,omitempty"`
	RepoId *Id                `json:"repo_id,omitempty"`
	Allow  bool               `json:"allow,omitempty"`
	// readers: the StorageBroughtReader.Mark that the page showed. With other people by now, nothing is allowed
	ReadersMark string `json:"readers_mark,omitempty"`
}

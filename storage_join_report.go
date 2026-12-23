//go:build !sidecar_http && !ios_extension

// This device's join of another store of its network as a person sees it (§7.9's D-TEAM-37): `ur storage join` over the
// daemon's storage.join_status, and an app over its own Sidecar or its daemon's (§18's Storage().GetStoreJoin).

package sidecar

// The daemon's methods of a join, which ur daemon serves (cli's cmd_storage_join.go): the join as it stands, and the
// person's word on one store, a confirmed control call alone. Both answer a StoreJoinReport.
const (
	DaemonMethodStorageJoinStatus = "storage.join_status"
	DaemonMethodStorageJoin       = "storage.join"
)

// storage.join_status's and storage.join's params.
type DaemonStorageJoinParams struct {
	Network string `json:"network,omitempty"`
	// storage.join_status: list the stores again now
	Refresh bool `json:"refresh,omitempty"`
	// storage.join: the holder whose store the person judged, the number they compared, and their no
	Holder  *Id    `json:"holder,omitempty"`
	Number  string `json:"number,omitempty"`
	Decline bool   `json:"decline,omitempty"`
}

// One store the last list named.
type StoreJoinReportCandidate struct {
	// the device that holds the store, or the one that founded the hosted store's log
	Holder Id `json:"holder"`
	// the digits a person compares, "" until the store's log verified
	SafetyNumber string `json:"safety_number,omitempty"`
	Confirmed    bool   `json:"confirmed,omitempty"`
	Paired       bool   `json:"paired,omitempty"`
	Declined     bool   `json:"declined,omitempty"`
	Admitted     bool   `json:"admitted,omitempty"`
	Refused      string `json:"refused,omitempty"`
	Offline      bool   `json:"offline,omitempty"`
	// the network's hosted store
	Hosted bool `json:"hosted,omitempty"`
}

// The join: ids and numbers a person compares, never a digest or a key.
type StoreJoinReport struct {
	// this device, whose id the other device is asked to approve
	SidecarId Id     `json:"sidecar_id"`
	Stage     string `json:"stage"`
	Lists     uint64 `json:"lists"`
	ListError string `json:"list_error,omitempty"`
	// whose store was joined, nil before, and whether that is the hosted store
	Joined     *Id                         `json:"joined,omitempty"`
	Hosted     bool                        `json:"hosted,omitempty"`
	Candidates []*StoreJoinReportCandidate `json:"candidates"`
}

// The join as it stands now.
func (self *Sidecar) StoreJoinReport() (*StoreJoinReport, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	status := self.StoreJoinStatus()
	report := &StoreJoinReport{SidecarId: identity.SidecarId, Stage: string(status.Stage), Lists: status.Lists,
		ListError: status.ListError, Candidates: []*StoreJoinReportCandidate{}}
	if status.Joined != nil {
		holderId := status.Joined.HolderId
		report.Joined, report.Hosted = &holderId, status.Joined.Hosted
	}
	for _, candidate := range status.Candidates {
		report.Candidates = append(report.Candidates, &StoreJoinReportCandidate{Holder: candidate.HolderId, SafetyNumber: candidate.SafetyNumber,
			Confirmed: candidate.Confirmed, Paired: candidate.ConfirmedBy == StorageJoinConfirmedPaired,
			Declined: candidate.Declined, Admitted: candidate.Admitted, Refused: candidate.Refused, Offline: candidate.Offline, Hosted: candidate.Hosted})
	}
	return report, nil
}

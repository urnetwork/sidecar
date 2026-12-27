//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's methods over what this device made for a store that left it (storage_left.go), what `ur storage left`
// sends:
//
//	storage.left         plain: each change and each log's record entries that stay, by kind, repo, name and time, never
//	                     their content
//	storage.left.export  Confirm: {dir: an absolute folder}, their content written into a new folder there. Text leaves
//	                     the sealed store, so it runs only from a control call the person confirmed, and the runs of a
//	                     harness the caller came from are tainted first, as `ur record export` taints them

package sidecar

import "context"

const (
	DaemonMethodStorageLeft       = "storage.left"
	DaemonMethodStorageLeftExport = "storage.left.export"
)

// storage.left's params.
type DaemonStorageLeftParams struct {
	Network string `json:"network,omitempty"`
}

// One change that stays, or one log's record entries.
type DaemonStorageLeftItem struct {
	// file, message, git or record
	Kind      string   `json:"kind"`
	RepoId    Id       `json:"repo_id"`
	Repo      string   `json:"repo,omitempty"`
	Names     []string `json:"names,omitempty"`
	Count     int      `json:"count"`
	MadeMs    int64    `json:"made_ms"`
	ByteCount int64    `json:"byte_count,omitempty"`
	// an import of an older export took it from the storage in use
	Imported bool `json:"imported,omitempty"`
}

// Both methods' reply. Dir is the folder an export made, "" with nothing to write; Unwritten counts what is not in it, a
// change or a record entry that no longer reads, each named in its index with why.
type DaemonStorageLeftReply struct {
	Items     []*DaemonStorageLeftItem `json:"items"`
	Dir       string                   `json:"dir,omitempty"`
	Unwritten int                      `json:"unwritten,omitempty"`
	Refusal   *DaemonStorageRefusal    `json:"refusal,omitempty"`
}

// The reply that lists items, and names dir as the folder an export of them made.
func newDaemonStorageLeftReply(items []*StorageLeftItem, dir string) *DaemonStorageLeftReply {
	reply := &DaemonStorageLeftReply{Items: []*DaemonStorageLeftItem{}, Dir: dir}
	for _, item := range items {
		reply.Items = append(reply.Items, &DaemonStorageLeftItem{
			Kind: string(item.Kind), RepoId: item.RepoId, Repo: item.Repo, Names: item.Names, Count: item.Count, MadeMs: item.MadeMs, ByteCount: item.ByteCount, Imported: item.Imported,
		})
	}
	return reply
}

// The two methods; the daemon's composition registers them with RegisterMethod beside DaemonStorageMethods.
func DaemonStorageLeftMethods(daemon *Daemon) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStorageLeft,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStorageLeftParams{}); err != nil {
					return nil, err
				}
				items, err := call.Sidecar.StorageLeft()
				if err != nil {
					return nil, err
				}
				return newDaemonStorageLeftReply(items, ""), nil
			},
		},
		{
			Name:    DaemonMethodStorageLeftExport,
			Network: true,
			Confirm: true,
			// one cut short leaves a part of the content, readable, in a folder its caller never hears of
			Long: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageFolderParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				dir, err := daemonStorageDir(params.Dir)
				if err != nil {
					return nil, err
				}
				if call.Hello != nil && 0 < call.Hello.PeerPid {
					if err := call.Sidecar.TaintAncestorRuns(ctx, int(call.Hello.PeerPid)); err != nil {
						return nil, err
					}
				}
				exported, err := call.Sidecar.ExportStorageLeft(ctx, dir, daemonStorageOrigin(call))
				if err != nil {
					return nil, err
				}
				reply := newDaemonStorageLeftReply(exported.Items, exported.Dir)
				reply.Unwritten = exported.UnwrittenCount
				return reply, nil
			},
		},
	}
}

// ur storage left [<dir>] (storage_left.go): what this device made for a store that left it and the storage it uses now,
// hosted or at home, could not take in. Without a folder it lists it; with one it asks on /dev/tty, for text leaves the sealed store, and writes it
// into a new folder there.

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// See the file header.
func runUrStorageLeft(ctx context.Context, cli *urCli, network string, dir string) error {
	reply := &sidecar.DaemonStorageLeftReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageLeft, &sidecar.DaemonStorageLeftParams{Network: network}, false, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	if len(reply.Items) == 0 {
		cli.printf("nothing on this device waits for a storage that left it\n")
		return nil
	}
	for _, item := range reply.Items {
		cli.printf("%s\n", urStorageLeftLine(item))
	}
	imported := 0
	for _, item := range reply.Items {
		if item.Imported {
			imported += 1
		}
	}
	if 0 < imported {
		cli.printf("%s set aside: the storage in use came back from an export taken before them, and nothing merges them into it. ur storage left <folder> writes them out.\n",
			urStorageChangesText(imported))
	}
	if dir == "" && imported == len(reply.Items) {
		return nil
	}
	if dir == "" {
		cli.printf("this device made these for storage it used before, and the storage it uses now does not hold them. They go there should this device use that storage again; ur storage left <folder> writes them out.\n")
		return nil
	}
	absolute, err := urStorageAbsoluteDir(dir)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Write them, readable by any program, into a new folder in %s?", absolute))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing written\n")
		return nil
	}
	written := &sidecar.DaemonStorageLeftReply{}
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodStorageLeftExport, &sidecar.DaemonStorageFolderParams{Network: network, Dir: absolute}, true, written); err != nil {
		return err
	}
	if written.Refusal != nil {
		return urStorageRefusalError(written.Refusal)
	}
	if written.Dir == "" {
		cli.printf("nothing is left to write\n")
		return nil
	}
	cli.printf("written into %s: index.jsonl names each. They also stay on this device.\n", written.Dir)
	if 0 < written.Unwritten {
		cli.printf("%d could not be read and are not there: index.jsonl says why.\n", written.Unwritten)
	}
	return nil
}

// "2026-12-24 05:10  message, 1.2 KB", its repo and names where it has any.
func urStorageLeftLine(item *sidecar.DaemonStorageLeftItem) string {
	what := map[string]string{"file": "file change", "message": "message", "git": "git push", "record": "record entry"}[item.Kind]
	if what == "" {
		what = item.Kind
	}
	if 1 < item.Count {
		what = fmt.Sprintf("%d record entries", item.Count)
	}
	if 0 < len(item.Names) {
		what += " of " + urSearchSafe(strings.Join(item.Names, ", "))
	}
	if repo := urSearchSafe(item.Repo); repo != "" {
		what += " in " + repo
	}
	if 0 < item.ByteCount {
		what += ", " + urStorageSizeText(item.ByteCount)
	}
	return time.UnixMilli(item.MadeMs).UTC().Format("2006-01-02 15:04") + "  " + what
}

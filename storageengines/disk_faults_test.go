//go:build !js

package storageengines

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Content whose reader is cut off halfway: at runs once there, and then it goes on.
type cutContent struct {
	rest *bytes.Reader
	half int
	at   func()
}

func (self *cutContent) Read(p []byte) (int, error) {
	if self.at != nil && self.rest.Len() <= self.half {
		self.at()
		self.at = nil
	}
	return self.rest.Read(p[:min(len(p), 64<<10)])
}

var _ io.Reader = (*cutContent)(nil)

// The phone dies while a file is written, and later its disk is full. What was stored before reads each time. The file cut
// off is there whole or not at all; a write on the full disk is refused with that reason, and lands once there is room.
func TestAPhonesStorageOutlivesACutAndAFullDisk(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	defer passTestTime(ctx, net)()

	disk := sidecartest.NewFakeFs(nil, nil)
	phone := newTestIslandOn(t, ctx, net, networkId, "phone", disk)
	phone.startNetwork()
	repoId := phone.writeNote("stored before")
	phone.requireNote("before the cut", repoId, "stored before")

	large := bytes.Repeat([]byte("written as the phone dies "), 40_000)
	writeCtx, endWrite := context.WithCancel(ctx)
	defer endWrite()
	content := &cutContent{rest: bytes.NewReader(large), half: len(large) / 2, at: func() {
		disk.PowerLoss()
		// the app is gone with the phone, so nobody tries again
		endWrite()
	}}
	if _, err := phone.evs().Repo(repoId).Write(writeCtx, &sidecar.EvsWriteArgs{Path: "large", Content: content, Size: int64(len(large))}); err == nil {
		t.Error("a write that the phone didn't live through says that it landed")
	}
	if content.at != nil {
		t.Fatal("the phone never died")
	}
	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	phone.open()
	phone.requireNote("after the cut", repoId, "stored before")
	var held bytes.Buffer
	if _, err := phone.evs().Repo(repoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: "large", Fresh: true}, &held); err == nil && !bytes.Equal(held.Bytes(), large) {
		t.Errorf("the file cut off reads %d of %d bytes", held.Len(), len(large))
	}

	write := func(path string) error {
		_, err := phone.evs().Repo(repoId).Write(ctx, &sidecar.EvsWriteArgs{Path: path, Content: bytes.NewReader(large), Size: int64(len(large))})
		return err
	}
	disk.SetDiskByteCount(disk.ByteCount() + 8<<20)
	phone.until("a write is refused for the full disk", func() bool {
		var refused *sidecar.EvsError
		return errors.As(write("more"), &refused) && refused.Quota.GetLimitKey() == "store_disk"
	})
	phone.requireNote("on the full disk", repoId, "stored before")
	disk.SetDiskByteCount(0)
	phone.until("a write lands once there is room", func() bool { return write("later") == nil })
	phone.requireNote("after it all", repoId, "stored before")
}

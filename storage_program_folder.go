//go:build !sidecar_http && !ios_extension

// The folder that an export goes to or comes from, as the store's program reaches it on the page's side
// (storage_program.go):
//
//	GET /folder?id=&name=   the file, its size as Content-Length
//	PUT /folder?id=&name=   the file whole: a body that breaks off puts nothing there
//	call list, remove       its names, some hundred in a line, and the end of one
//
// An error is a storageProgramError in a header, with status 500.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

const (
	storageProgramErrorHeader = "X-Storage-Error"
	// the names in one line of a listing
	storageProgramListCount = 256
)

var errStorageProgramAborted = errors.New("storage folder: the file was given up")

// What the page's side holds for one export or import.
type storageProgramFolder struct {
	folder StorageFolder
	// signs an export's manifest, nil for an import
	sign func(body []byte) ([]byte, error)
}

// How a folder is named to the store's side.
type storageProgramFolderRef struct {
	Id Id `json:"id"`
	// it can remove a file (StorageFolderRemover)
	Removes bool `json:"removes"`
}

// One file of a folder, as the call about it names it.
type storageProgramFile struct {
	FolderId  Id     `json:"folder_id"`
	Name      string `json:"name"`
	ByteCount int64  `json:"byte_count"`
}

// Serves the folders' files, on the page's side.
func serveStorageProgramFolder(folders *storageProgramHeld[*storageProgramFolder], w http.ResponseWriter, request *http.Request) {
	refuse := func(err error) {
		data, _ := json.Marshal(newStorageProgramError(err))
		w.Header().Set(storageProgramErrorHeader, url.QueryEscape(string(data)))
		w.WriteHeader(http.StatusInternalServerError)
	}
	query := request.URL.Query()
	id, err := ParseId(query.Get("id"))
	if err != nil {
		refuse(err)
		return
	}
	held, err := folders.get(id)
	if err != nil {
		refuse(err)
		return
	}
	name := query.Get("name")
	if request.Method != http.MethodPut {
		file, byteCount, err := held.folder.OpenFile(name)
		if err != nil {
			refuse(err)
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(byteCount, 10))
		_, _ = io.Copy(w, file)
		return
	}
	writer, err := held.folder.CreateFile(name)
	if err != nil {
		refuse(err)
		return
	}
	defer writer.Abort()
	if _, err := io.Copy(writer, request.Body); err != nil {
		refuse(err)
		return
	}
	if err := writer.Commit(); err != nil {
		refuse(err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Answers the calls list, remove and sign on folders, on the page's side.
func addStorageProgramFolderCalls(side *storageProgramSide, folders *storageProgramHeld[*storageProgramFolder]) {
	side.calls["list"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramFile, tell *storageProgramTell) (any, error) {
		held, err := folders.get(args.FolderId)
		if err != nil {
			return nil, err
		}
		files := []*storageProgramFile{}
		err = held.folder.ListFiles(args.Name, func(name string, byteCount int64) error {
			files = append(files, &storageProgramFile{Name: name, ByteCount: byteCount})
			if len(files) == storageProgramListCount {
				tell.progress(files)
				files = files[:0]
			}
			return ctx.Err()
		})
		if err != nil {
			return nil, err
		}
		tell.progress(files)
		return nil, nil
	})
	side.calls["remove"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramFile, tell *storageProgramTell) (any, error) {
		held, err := folders.get(args.FolderId)
		if err != nil {
			return nil, err
		}
		remover, ok := held.folder.(StorageFolderRemover)
		if !ok {
			return nil, ErrStorageUnsupported
		}
		return nil, remover.RemoveFile(args.Name)
	})
	side.calls["sign"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramSign, tell *storageProgramTell) (any, error) {
		held, err := folders.get(args.FolderId)
		if err != nil {
			return nil, err
		}
		if held.sign == nil {
			return nil, ErrStorageUnsupported
		}
		return held.sign(args.Body)
	})
}

// A folder's body that the page is asked to sign.
type storageProgramSign struct {
	FolderId Id     `json:"folder_id"`
	Body     []byte `json:"body"`
}

// The page's folder, on the store's side.
type storageProgramRemoteFolder struct {
	ctx  context.Context
	side *storageProgramSide
	id   Id
}

var _ StorageFolder = (*storageProgramRemoteFolder)(nil)

// One that can remove a file.
type storageProgramRemoteRemover struct {
	*storageProgramRemoteFolder
}

var _ StorageFolderRemover = storageProgramRemoteRemover{}

// The folder that ref names, for as long as ctx.
func (self *storageProgramSide) folder(ctx context.Context, ref *storageProgramFolderRef) StorageFolder {
	folder := &storageProgramRemoteFolder{ctx: ctx, side: self, id: ref.Id}
	if ref.Removes {
		return storageProgramRemoteRemover{storageProgramRemoteFolder: folder}
	}
	return folder
}

// One request for the file name, its answer checked.
func (self *storageProgramRemoteFolder) file(ctx context.Context, method string, name string, body io.Reader) (*http.Response, error) {
	query := url.Values{"id": {self.id.String()}, "name": {name}}
	request, err := http.NewRequestWithContext(ctx, method, storageProgramUrl+storageProgramFolderPath+"?"+query.Encode(), body)
	if err != nil {
		return nil, err
	}
	response, err := self.side.transport.RoundTrip(request)
	if err != nil {
		return nil, storageProgramUnreachable(ctx, err)
	}
	if response.StatusCode < http.StatusBadRequest {
		return response, nil
	}
	defer response.Body.Close()
	crossed := &storageProgramError{}
	data, err := url.QueryUnescape(response.Header.Get(storageProgramErrorHeader))
	if err != nil || json.Unmarshal([]byte(data), crossed) != nil {
		return nil, fmt.Errorf("%w: a file answered %d", ErrStorageStoreUnreachable, response.StatusCode)
	}
	return nil, crossed.err()
}

// See StorageFolder.
func (self *storageProgramRemoteFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	response, err := self.file(self.ctx, http.MethodGet, name, nil)
	if err != nil {
		return nil, 0, err
	}
	return response.Body, response.ContentLength, nil
}

// See StorageFolder.
func (self *storageProgramRemoteFolder) CreateFile(name string) (StorageFolderWriter, error) {
	reader, writer := io.Pipe()
	created := &storageProgramRemoteWriter{writer: writer, done: make(chan struct{})}
	go func() {
		defer close(created.done)
		// a body that ends with an error breaks the request off
		response, err := self.file(self.ctx, http.MethodPut, name, io.NopCloser(reader))
		if err == nil {
			response.Body.Close()
		}
		created.err = err
		if err == nil {
			err = io.ErrClosedPipe
		}
		reader.CloseWithError(err)
	}()
	return created, nil
}

// See StorageFolder.
func (self *storageProgramRemoteFolder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	var visitErr error
	err := self.side.call(ctx, "list", &storageProgramFile{FolderId: self.id, Name: prefix}, nil, func(data json.RawMessage) {
		files := []*storageProgramFile{}
		if visitErr != nil {
			return
		}
		visitErr = json.Unmarshal(data, &files)
		for _, file := range files {
			if visitErr == nil {
				visitErr = visit(file.Name, file.ByteCount)
			}
		}
		if visitErr != nil {
			cancel()
		}
	})
	if visitErr != nil {
		return visitErr
	}
	return err
}

// See StorageFolderRemover.
func (self storageProgramRemoteRemover) RemoveFile(name string) error {
	return self.side.call(self.ctx, "remove", &storageProgramFile{FolderId: self.id, Name: name}, nil, nil)
}

// A file on its way to the page's folder.
type storageProgramRemoteWriter struct {
	writer *io.PipeWriter
	done   chan struct{}
	// what the request ended with, once done
	err error
}

// See io.Writer.
func (self *storageProgramRemoteWriter) Write(data []byte) (int, error) {
	return self.writer.Write(data)
}

// See StorageFolderWriter.
func (self *storageProgramRemoteWriter) Commit() error {
	self.writer.Close()
	<-self.done
	return self.err
}

// See StorageFolderWriter.
func (self *storageProgramRemoteWriter) Abort() {
	self.writer.CloseWithError(errStorageProgramAborted)
	<-self.done
}

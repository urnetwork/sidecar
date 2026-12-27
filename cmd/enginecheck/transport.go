package main

// Where the pull's requests go: an engine's archive to its release, and a model's chunks, which ur takes from the api, to
// the publisher's file; or both to files of a folder. The pull checks each byte against the manifest whichever it is.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Stands for the api, and is asked for nothing: the name is no address (RFC 6761).
const (
	checkApiHost = "engine-check.invalid"
	checkApiUrl  = "https://" + checkApiHost
)

type checkTransport struct {
	// a model's file by its SHA-256
	modelFiles     map[string]*sidecar.InferManifestModelFile
	chunkByteCount int64
	fromFolder     string
	network        http.RoundTripper
}

func newCheckTransport(manifest *sidecar.InferManifest, chunkByteCount int64, fromFolder string) *checkTransport {
	modelFiles := map[string]*sidecar.InferManifestModelFile{}
	for _, model := range manifest.Models {
		for _, file := range model.Files {
			modelFiles[file.Sha256] = file
		}
	}
	return &checkTransport{modelFiles: modelFiles, chunkByteCount: chunkByteCount, fromFolder: fromFolder, network: http.DefaultTransport}
}

// See http.RoundTripper.
func (self *checkTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Hostname() == checkApiHost {
		return self.chunk(request)
	}
	if response, err := self.local(request, request.URL.Path, request.Header.Get("Range")); response != nil || err != nil {
		return response, err
	}
	return self.network.RoundTrip(request)
}

// GET /compute/models/<sha256>/chunks/<n>, as the api would answer it: a 200 with the chunk's bytes alone.
func (self *checkTransport) chunk(request *http.Request) (*http.Response, error) {
	parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[0] != "compute" || parts[1] != "models" || parts[3] != "chunks" {
		return nil, fmt.Errorf("nothing answers %s here", request.URL.Path)
	}
	file := self.modelFiles[parts[2]]
	number, err := strconv.ParseInt(parts[4], 10, 32)
	if file == nil || err != nil || number < 0 || file.ByteCount <= number*self.chunkByteCount {
		return nil, fmt.Errorf("the manifest has no %s", request.URL.Path)
	}
	start := number * self.chunkByteCount
	end := min(start+self.chunkByteCount, file.ByteCount) - 1
	span := fmt.Sprintf("bytes=%d-%d", start, end)
	response, err := self.local(request, file.Url, span)
	if response == nil && err == nil {
		var part *http.Request
		if part, err = http.NewRequestWithContext(request.Context(), http.MethodGet, file.Url, nil); err != nil {
			return nil, err
		}
		part.Header.Set("Range", span)
		part.Header.Set("Accept-Encoding", "identity")
		response, err = (&http.Client{Transport: self.network}).Do(part)
	}
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusPartialContent {
		response.Body.Close()
		return nil, fmt.Errorf("%s answered %d to a request for a part", response.Request.URL.Hostname(), response.StatusCode)
	}
	response.StatusCode, response.Status = http.StatusOK, "200 OK"
	response.Request = request
	return response, nil
}

// The part of the folder's file of address's name; nil, nil where there is no folder or no such file in it.
func (self *checkTransport) local(request *http.Request, address string, span string) (*http.Response, error) {
	if self.fromFolder == "" {
		return nil, nil
	}
	file, err := os.Open(filepath.Join(self.fromFolder, path.Base(address)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stat, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	start, end := int64(0), int64(0)
	if n, err := fmt.Sscanf(span, "bytes=%d-%d", &start, &end); n != 2 || err != nil || start < 0 || end < start || stat.Size() <= end {
		file.Close()
		return nil, fmt.Errorf("%s has no part %q", file.Name(), span)
	}
	return &http.Response{
		StatusCode:    http.StatusPartialContent,
		Status:        "206 Partial Content",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", start, end, stat.Size())}},
		Body:          &checkPart{Reader: io.NewSectionReader(file, start, end-start+1), file: file},
		ContentLength: end - start + 1,
		Request:       request,
	}, nil
}

// A part of an open file, which closes it.
type checkPart struct {
	io.Reader
	file *os.File
}

// See io.Closer.
func (self *checkPart) Close() error {
	return self.file.Close()
}

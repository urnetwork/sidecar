//go:build !ios_extension && !sidecar_http

// The artifacts a release pins, on the runner (DESIGN-COMPUTE §41.21, §41.29). One is fetched by the enclave's own way
// out, only from the https address the signed release names, and kept only once every byte matches the release's
// SHA-256. Nothing is read from it, unpacked or run before that, and a tool the release pins nowhere is never fetched.
// A verified artifact stays in the device's sealed store by its digest, so the next run fetches nothing.
package sidecar

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// The runner's verified artifacts. Safe for concurrent use: two runs that miss one tool fetch it twice and keep one.
type programTemplateTools struct {
	settings *ProgramSettings
	fetch    *FetchSettings
	// The enclave's way out, opened for one artifact.
	open  FetchSessionOpener
	store func() SidecarStore
	// The roots a tool's host chains to, the fetcher's own; nil for the system's.
	roots func() *x509.CertPool
	// Opens a tool that the enclave's image holds (program_template_native_image.go).
	openTool templateToolOpener
}

// The tools of a sidecar's runs.
func newProgramTemplateTools(sidecar *Sidecar, settings *ProgramSettings) *programTemplateTools {
	fetch := DefaultFetchSettings()
	if sidecar.settings != nil && sidecar.settings.Fetch != nil {
		fetch = sidecar.settings.Fetch
	}
	return &programTemplateTools{settings: settings, fetch: fetch, open: sidecar.fetchSessionOpener(nil), store: sidecar.LocalStore, openTool: openTemplateToolFile,
		roots: func() *x509.CertPool {
			client, err := sidecar.FetchClient()
			if err != nil {
				return nil
			}
			return client.rootCAs
		}}
}

// The sealed directory the artifacts are kept in.
func (self *programTemplateTools) directory() (SidecarStore, error) {
	return self.store().Directory("template-tools", "template-tools")
}

// The verified artifact, from the store or from its address. Reading it is reading authenticated bytes: the store seals
// what the digest passed. One of the enclave's image is held to its pin as it is read, by the last read.
func (self *programTemplateTools) artifact(ctx context.Context, tool *ProgramTemplateTool) (io.ReadCloser, error) {
	if tool.image != nil {
		return self.imaged(tool)
	}
	digest, ok := tool.digest()
	if !ok || !tool.valid() {
		return nil, ErrProgramInvalid
	}
	store, err := self.directory()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(tool.Sha256)
	if err == nil {
		return reader, nil
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		// a file the store refuses is fetched again, never read
		if err := store.Remove(tool.Sha256); err != nil {
			return nil, err
		}
	}
	if err := self.keep(ctx, store, tool, digest); err != nil {
		return nil, err
	}
	return store.Open(tool.Sha256)
}

// Fetches one artifact into the store. It shows there only once its digest passed.
func (self *programTemplateTools) keep(ctx context.Context, store SidecarStore, tool *ProgramTemplateTool, digest ProgramSha256) error {
	if self.settings.TemplateToolFetchTimeout <= 0 || self.settings.TemplateToolMaxByteCount <= 0 {
		return ErrProgramTemplateUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.TemplateToolFetchTimeout)
	defer cancel()
	writer, err := store.Create(tool.Sha256)
	if err != nil {
		return err
	}
	defer writer.Close()
	hash := sha256.New()
	bounded := &templateBoundedWriter{writer: io.MultiWriter(hash, writer), remaining: self.settings.TemplateToolMaxByteCount}
	err = self.download(ctx, tool.Url, bounded)
	switch {
	case errors.Is(err, errTemplateBound):
		return self.mismatch(tool)
	case err != nil:
		return templatePassing(err, "%s %s could not be fetched for the checks.", tool.Tool, tool.Version)
	case ProgramSha256(hash.Sum(nil)) != digest:
		return self.mismatch(tool)
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	return self.prune(store, tool.Sha256)
}

// The refusal of an artifact whose bytes are not the release's, which no other try can change.
func (self *programTemplateTools) mismatch(tool *ProgramTemplateTool) error {
	err := templateToolMismatch(ProgramTemplateCheck{Tool: tool.Tool, Version: tool.Version})
	return templateRefusal(err, "%s %s: checksum doesn't match the lockfile", tool.Tool, tool.Version)
}

// Drops artifacts past the settings' bound, those this release no longer pins first and never the one just kept.
func (self *programTemplateTools) prune(store SidecarStore, kept string) error {
	entries, err := store.List("")
	if err != nil {
		return err
	}
	pinned := map[string]bool{}
	for _, tool := range releaseTemplateTools(self.settings.TemplateToolPlatform) {
		pinned[tool.Sha256] = true
	}
	slices.SortStableFunc(entries, func(a, b SidecarStoreEntry) int {
		switch {
		case pinned[a.Name] == pinned[b.Name]:
			return strings.Compare(a.Name, b.Name)
		case pinned[a.Name]:
			return -1
		}
		return 1
	})
	remaining := self.settings.TemplateToolCacheMaxByteCount
	for _, entry := range entries {
		if entry.Name == kept {
			remaining -= entry.ByteCount
		}
	}
	for _, entry := range entries {
		if entry.Name == kept {
			continue
		}
		if remaining < entry.ByteCount {
			if err := store.Remove(entry.Name); err != nil {
				return err
			}
			continue
		}
		remaining -= entry.ByteCount
	}
	return nil
}

// One GET through one session of the enclave's egress, its redirects held to https and to the fetch settings' count.
// It sends no cookie, credential or name of the member's, and takes the body as it is.
func (self *programTemplateTools) download(ctx context.Context, address string, out io.Writer) error {
	session, err := self.open(ctx)
	if err != nil {
		return err
	}
	defer session.Close()
	current, err := url.Parse(address)
	if err != nil {
		return err
	}
	for redirects := 0; redirects <= self.fetch.FetchRedirectMaxCount; redirects++ {
		if current.Scheme != "https" || current.User != nil || current.Hostname() == "" {
			return fetchRefusal(FetchCodeRedirectRefused, nil, "a tool is fetched over https alone")
		}
		next, err := self.hop(ctx, session, current, out)
		if err != nil || next == nil {
			return err
		}
		current = next
	}
	return fetchRefusal(FetchCodeRedirectRefused, nil, "more than %d redirects", self.fetch.FetchRedirectMaxCount)
}

// One request on a connection of its own, pinned to the addresses its lookup checked: the body written out, or the
// address it redirects to.
func (self *programTemplateTools) hop(ctx context.Context, session FetchSession, target *url.URL, out io.Writer) (*url.URL, error) {
	port := fetchUrlPort(target)
	if !EgressPortAllowed(port, self.fetch) {
		return nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "a port the egress does not dial")
	}
	addrs, err := session.Resolve(ctx, target.Hostname())
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network string, address string) (net.Conn, error) {
			return session.DialPinned(dialCtx, target.Hostname(), port, addrs)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    self.roots(),
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			// no client certificate, whatever the host asks
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			},
		},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(self.fetch.FetchHeaderMaxByteCount),
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header = http.Header{"User-Agent": {"ur-template"}, "Accept": {"application/octet-stream"}}
	request.Close = true
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if location, ok := fetchRedirectLocation(&fetchHopResponse{status: response.StatusCode, header: response.Header}); ok {
		return target.Parse(location)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the tool's host answered %d", response.StatusCode)
	}
	_, err = io.Copy(out, response.Body)
	return nil, err
}

// Lays the artifacts out in a sandbox: each unpacked once under tools, each command a link in bin. Several checks may
// name one artifact, as a linter's own rules do; two artifacts with one command prove neither. The daemon reads the
// archives, so the container gets only plain files and links that stay inside their own tool.
func (self *programTemplateTools) lay(ctx context.Context, sandbox *programTemplateSandbox, tools []*ProgramTemplateTool) error {
	for _, name := range []string{"bin", "tools"} {
		if err := sandbox.remove(ctx, name); err != nil {
			return err
		}
	}
	sandbox.imaged, sandbox.checked = nil, nil
	return sandbox.unpack(ctx, "", func(archive *tar.Writer) error {
		made := map[string]bool{}
		type laid struct {
			root  string
			files map[string]bool
		}
		artifacts := map[string]*laid{}
		linked := map[string]string{}
		for _, tool := range tools {
			// one file's name is its command's, so another command makes another artifact of the same bytes
			key := tool.Sha256 + " " + tool.Format
			if tool.Format == ProgramTemplateToolFile {
				key += " " + strings.Join(slices.Sorted(maps.Keys(tool.Commands)), " ")
			}
			artifact := artifacts[key]
			if artifact == nil {
				artifact = &laid{root: fmt.Sprintf("tools/%d", len(artifacts))}
				var err error
				if artifact.files, err = self.unpack(ctx, archive, tool, artifact.root, made); err != nil {
					return err
				}
				artifacts[key] = artifact
			}
			for _, command := range slices.Sorted(maps.Keys(tool.Commands)) {
				file := tool.Commands[command]
				if file == "" {
					file = command
				}
				target := "../" + artifact.root + "/" + file
				if linked[command] == target {
					continue
				}
				if !artifact.files[file] || linked[command] != "" {
					return fmt.Errorf("%w: %s %s has no command %s of its own", ErrProgramInvalid, tool.Tool, tool.Version, command)
				}
				linked[command] = target
				if err := templateArchiveParents(archive, "bin/"+command, made); err != nil {
					return err
				}
				if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: "bin/" + command, Linkname: target, Mode: 0o777, ModTime: time.Unix(0, 0)}); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// What an archive may still bring.
type templateToolBound struct {
	entries int
	bytes   int64
}

// Takes one entry, or refuses the archive.
func (self *templateToolBound) take(size int64) error {
	if self.entries <= 0 || size < 0 || self.bytes < size {
		return fmt.Errorf("%w: a tool's archive is too large", ErrProgramInvalid)
	}
	self.entries--
	self.bytes -= size
	return nil
}

// Writes one verified artifact under root and answers the files it holds, by their path in it.
func (self *programTemplateTools) unpack(ctx context.Context, archive *tar.Writer, tool *ProgramTemplateTool, root string, made map[string]bool) (map[string]bool, error) {
	artifact, err := self.artifact(ctx, tool)
	if err != nil {
		return nil, err
	}
	defer artifact.Close()
	files := map[string]bool{}
	bound := &templateToolBound{entries: self.settings.TemplateToolEntryMaxCount, bytes: self.settings.TemplateToolExpandedMaxByteCount}
	// One file of the artifact, its size known before its bytes.
	write := func(name string, size int64, executable bool, link string, content io.Reader) error {
		name = strings.TrimPrefix(path.Clean("/"+name), "/")
		if !templatePath(name) || files[name] {
			return fmt.Errorf("%w: a tool's archive has a file name it may not have", ErrProgramInvalid)
		}
		if err := errors.Join(ctx.Err(), bound.take(size)); err != nil {
			return err
		}
		header := &tar.Header{Typeflag: tar.TypeReg, Name: root + "/" + name, Size: size, Mode: 0o644, ModTime: time.Unix(0, 0)}
		if executable {
			header.Mode = 0o755
		}
		if link != "" {
			// Cleaned, a link only climbs before it descends, so it can't leave its own tool through another link.
			target := path.Join(path.Dir(name), link)
			if path.IsAbs(link) || target == ".." || strings.HasPrefix(target, "../") {
				return fmt.Errorf("%w: a tool's archive has a link out of itself", ErrProgramInvalid)
			}
			header.Typeflag, header.Linkname, header.Size, header.Mode = tar.TypeSymlink, path.Clean(link), 0, 0o777
		}
		if err := templateArchiveParents(archive, header.Name, made); err != nil {
			return err
		}
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		files[name] = true
		if link != "" {
			return nil
		}
		copied, err := io.Copy(archive, io.LimitReader(content, size))
		if err == nil && copied != size {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	switch tool.Format {
	case ProgramTemplateToolFile:
		err = self.spool(artifact, func(file *os.File, size int64) error {
			for command := range tool.Commands {
				return write(command, size, true, "", file)
			}
			return ErrProgramInvalid
		})
	case ProgramTemplateToolTarGz:
		err = templateReadToolTar(artifact, write)
	case programTemplateToolTar:
		if err = templateReadPlainToolTar(artifact, write); err == nil {
			// to its last byte, which says whether it is the pinned one
			_, err = io.Copy(io.Discard, artifact)
		}
	case ProgramTemplateToolZip:
		err = self.spool(artifact, func(file *os.File, size int64) error { return templateReadToolZip(file, size, write) })
	default:
		err = ErrProgramInvalid
	}
	return files, err
}

// Gives a reader that needs the whole artifact at once a file of this process that has no name.
func (self *programTemplateTools) spool(artifact io.Reader, read func(*os.File, int64) error) error {
	file, err := os.CreateTemp("", "ur-template-tool-")
	if err != nil {
		return err
	}
	defer func() {
		file.Close()
		os.Remove(file.Name())
	}()
	size, err := io.Copy(file, artifact)
	if err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return read(file, size)
}

// The regular files and links of a gzipped tar. A hard link is written as the link it is, relative to its own place.
func templateReadToolTar(reader io.Reader, write func(name string, size int64, executable bool, link string, content io.Reader) error) error {
	plain, err := gzip.NewReader(reader)
	if err != nil {
		return fmt.Errorf("%w: a tool's archive does not read", ErrProgramInvalid)
	}
	defer plain.Close()
	return templateReadPlainToolTar(plain, write)
}

// templateReadToolTar for a tar that isn't compressed.
func templateReadPlainToolTar(reader io.Reader, write func(name string, size int64, executable bool, link string, content io.Reader) error) error {
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: a tool's archive does not read", ErrProgramInvalid)
		}
		switch header.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader:
			continue
		case tar.TypeReg:
			err = write(header.Name, header.Size, header.Mode&0o111 != 0, "", archive)
		case tar.TypeSymlink:
			err = write(header.Name, 0, false, header.Linkname, nil)
		case tar.TypeLink:
			up := strings.Repeat("../", strings.Count(strings.TrimPrefix(path.Clean("/"+header.Name), "/"), "/"))
			err = write(header.Name, 0, false, up+strings.TrimPrefix(path.Clean("/"+header.Linkname), "/"), nil)
		default:
			err = fmt.Errorf("%w: a tool's archive has a file of another kind", ErrProgramInvalid)
		}
		if err != nil {
			return err
		}
	}
}

// The regular files and links of a zip.
func templateReadToolZip(file io.ReaderAt, size int64, write func(name string, size int64, executable bool, link string, content io.Reader) error) error {
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return fmt.Errorf("%w: a tool's archive does not read", ErrProgramInvalid)
	}
	for _, entry := range archive.File {
		mode := entry.Mode()
		if mode.IsDir() {
			continue
		}
		if err := func() error {
			content, err := entry.Open()
			if err != nil {
				return fmt.Errorf("%w: a tool's archive does not read", ErrProgramInvalid)
			}
			defer content.Close()
			switch {
			case mode.IsRegular():
				return write(entry.Name, int64(entry.UncompressedSize64), mode&0o111 != 0, "", content)
			case mode&os.ModeSymlink != 0:
				target, err := io.ReadAll(io.LimitReader(content, 4096))
				if err != nil || len(target) == 0 {
					return fmt.Errorf("%w: a tool's archive does not read", ErrProgramInvalid)
				}
				return write(entry.Name, 0, false, string(target), nil)
			}
			return fmt.Errorf("%w: a tool's archive has a file of another kind", ErrProgramInvalid)
		}(); err != nil {
			return err
		}
	}
	return nil
}

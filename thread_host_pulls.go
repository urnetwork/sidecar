//go:build !ios_extension && !sidecar_http

// The open pull requests an agent starts with (DESIGN-COMPUTE §36.14's pulls): the ones of the repository its folder is
// in, read through the person's connection to the host (thread_host.go). They are context alone: no thread is filed for
// one, and nothing is done with one unasked.

package sidecar

import (
	"context"
	"net/url"
	"strconv"
	"sync"
	"time"
)

var _ ThreadPullReader = (*harnessSidecarThreads)(nil)

// See ThreadPullReader. None where no connection of the person's reads the repository, or where its service lets only
// some models read what it answers (§25.10), since the session's model is not the reader's to know.
func (self *harnessSidecarThreads) OpenThreadPulls(ctx context.Context, folder string, limit int) ([]ThreadPull, error) {
	repositories, err := threadSessionRepositories(ctx, folder)
	if err != nil || len(repositories) == 0 {
		return nil, err
	}
	host, _, err := self.hosts.repository(ctx, repositories[0], self.settings.Scan)
	if err != nil || host == nil || host.Definition.ModelRule != ServiceModelAny {
		return nil, err
	}
	return host.openPulls(ctx, limit, self.settings)
}

// The repository's open pull requests, newest first and at most limit, each with the paths it changes. One whose paths
// do not read stands without them.
func (self *threadHost) openPulls(ctx context.Context, limit int, settings *ThreadSettings) ([]ThreadPull, error) {
	if limit <= 0 {
		return nil, nil
	}
	// GitHub's name for a page's length and Forgejo's
	page := func(count int) url.Values {
		return url.Values{"per_page": {strconv.Itoa(count)}, "limit": {strconv.Itoa(count)}}
	}
	query := page(limit)
	query.Set("state", "open")
	rows := []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
		Head   struct {
			Ref string `json:"ref"`
		} `json:"head"`
		CreatedAt time.Time `json:"created_at"`
	}{}
	if _, err := self.Get(ctx, "/pulls", query, &rows); err != nil {
		return nil, err
	}
	rows = rows[:min(limit, len(rows))]
	pulls := make([]ThreadPull, len(rows))
	places := make(chan struct{}, max(1, settings.ContextPullParallel))
	var reads sync.WaitGroup
	for i, row := range rows {
		pulls[i] = ThreadPull{Title: row.Title, Branch: row.Head.Ref, OpenedMillis: row.CreatedAt.UnixMilli()}
		reads.Go(func() {
			places <- struct{}{}
			defer func() { <-places }()
			files := []struct {
				Name string `json:"filename"`
			}{}
			if _, err := self.Get(ctx, "/pulls/"+strconv.Itoa(row.Number)+"/files", page(settings.PathMaxCount), &files); err != nil {
				return
			}
			for _, file := range files[:min(settings.PathMaxCount, len(files))] {
				pulls[i].Paths = append(pulls[i].Paths, file.Name)
			}
		})
	}
	reads.Wait()
	return pulls, ctx.Err()
}

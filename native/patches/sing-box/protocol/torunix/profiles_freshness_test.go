package torunix

import (
	"context"
	"net/url"
	"testing"
	"time"
)

func TestPublicFeedAge(t *testing.T) {
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)
	date := commitTime(`[{"commit":{"author":{"date":"2000-01-01T01:01:01Z"},"committer":{"date":"2026-12-30T13:00:00Z"}}}]`)
	if !freshCommit(date, now) || freshCommit(date, now.Add(time.Nanosecond)) || freshCommit(now.Add(time.Minute), now) {
		t.Fatal("age boundary")
	}
	for _, body := range []string{"[]", "{}", "null", "[{}]", "bad"} {
		if freshCommit(commitTime(body), now) {
			t.Fatal(body)
		}
	}
	for _, link := range feeds {
		u, e := url.Parse(commitURL(link))
		if e != nil || u.Host != "api.github.com" || u.Query().Get("sha") != "main" || u.Query().Get("path") == "" || u.Query().Get("per_page") != "1" {
			t.Fatal("invalid file history request")
		}
	}
	u, _ := url.Parse(commitURL("https://raw.githubusercontent.com/user/repo/main/files/White%20Vless.txt"))
	if u.Query().Get("path") != "files/White Vless.txt" {
		t.Fatal("path encoding")
	}
}
func TestExpiredFeedEvicted(t *testing.T) {
	key := idOf(feeds[0])
	g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: t.TempDir()}, cache: map[string][]string{key: {"hy2://pw@host:443"}}}
	g.feedDates.Store(key, time.Now().Add(-25*time.Hour))
	if len(g.load(context.Background(), false)) != 0 || len(g.cache[key]) != 0 {
		t.Fatal("stale feed retained")
	}
}

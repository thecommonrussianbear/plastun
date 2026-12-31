package torunix

import (
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

const publicFeedAge = 24 * time.Hour

// Only built-in public links may be sent to the GitHub commits endpoint.
func commitURL(link string) string {
	u, err := url.Parse(link)
	if err != nil || u.Host != "raw.githubusercontent.com" || u.Scheme != "https" {
		return ""
	}
	p := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 4)
	if len(p) != 4 || p[3] == "" {
		return ""
	}
	query := url.Values{"path": {p[3]}, "sha": {p[2]}, "per_page": {"1"}}
	return "https://api.github.com/repos/" + url.PathEscape(p[0]) + "/" + url.PathEscape(p[1]) + "/commits?" + query.Encode()
}

func commitTime(body string) time.Time {
	var entries []struct {
		Commit struct{ Committer struct{ Date time.Time } }
	}
	if json.Unmarshal([]byte(body), &entries) != nil || len(entries) != 1 {
		return time.Time{}
	}
	return entries[0].Commit.Committer.Date
}

func freshCommit(date, now time.Time) bool {
	return !date.IsZero() && !date.After(now) && now.Sub(date) <= publicFeedAge
}

type feedStamp struct{ Checked, Modified time.Time }

// Share only the file timestamp between preview and VPN. Recheck metadata
// after 15 minutes, and never extend the 24h deadline on cache hits.
func (g *profiles) publicTimestamp(link string, fetch func(string) string) time.Time {
	path := g.path("feed-date-" + idOf(link) + ".json")
	var stamp feedStamp
	now := time.Now()
	if g.cfg.Dir != "" {
		readData(path, &stamp)
	}
	if age := now.Sub(stamp.Checked); age >= 0 && age < 15*time.Minute && freshCommit(stamp.Modified, now) {
		return stamp.Modified
	}
	modified := commitTime(fetch(commitURL(link)))
	if !modified.IsZero() && !modified.After(time.Now()) && g.cfg.Dir != "" {
		saveData(path, feedStamp{Checked: time.Now(), Modified: modified})
	}
	return modified
}

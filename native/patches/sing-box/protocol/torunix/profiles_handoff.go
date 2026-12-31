package torunix

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Preview and the VPN may be different processes. Pass only recently
// downloaded built-in lists, never a live route, subscription or probe result.
type previewFeed struct {
	Started, Modified time.Time
	Interval          int
	Body              []byte
	Digest            string
}

func (g *profiles) feedPath(link string) string {
	return g.path("preview-feed-" + idOf(link) + ".json")
}

func (g *profiles) publicFeed(link string) bool {
	return g.cfg.Dir != "" && g.cfg.Mode != "manual" && g.cfg.Strategy != "private" &&
		slices.Contains(feeds, link) && !slices.Contains(g.cfg.Links, "sub+"+link)
}

func (g *profiles) offerFeed(link string, lines []string, started time.Time) {
	if !g.cfg.Preview || !g.cfg.Watch || !g.publicFeed(link) {
		return
	}
	body := strings.Join(lines, "\n")
	date, _ := g.feedDates.Load(idOf(link))
	modified, _ := date.(time.Time)
	if !freshCommit(modified, time.Now()) {
		return
	}
	saveData(g.feedPath(link), previewFeed{started, modified, g.cfg.Interval, []byte(body), idOf(link + "\n" + body)})
}

func (g *profiles) takeFeed(link string) (listResult, time.Time) {
	path := g.feedPath(link)
	claimed := path + ".take"
	var empty listResult
	var item previewFeed
	// At most one consumer. Reject malformed files and fall back to HTTPS.
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || os.Rename(path, claimed) != nil {
		return empty, time.Time{}
	}
	defer os.Remove(claimed)
	if st.Size() > 6<<20 { // JSON including base64 for a 4 MiB response
		return empty, time.Time{}
	}
	b, err := os.ReadFile(claimed)
	if err != nil || json.Unmarshal(b, &item) != nil || len(item.Body) == 0 || len(item.Body) > 4<<20 {
		return empty, time.Time{}
	}
	body := string(item.Body)
	if age := time.Since(item.Started); age < 0 || age > time.Minute ||
		item.Interval != g.cfg.Interval || item.Digest != idOf(link+"\n"+body) {
		return empty, time.Time{}
	}
	if !freshCommit(item.Modified, time.Now()) {
		return empty, time.Time{}
	}
	g.feedDates.Store(idOf(link), item.Modified)
	return listResult{idOf(link), strings.Split(body, "\n")}, item.Started
}

func (g *profiles) startupLists(ctx context.Context) (<-chan listResult, time.Time) {
	sources, _ := g.sources()
	forced := os.Remove(g.path("refresh")) == nil
	if forced {
		g.logUpdate("Списки VPN · запрошено внеплановое обновление")
	}
	var ready []listResult
	var first time.Time
	for _, link := range feeds {
		if g.cfg.Preview || forced || !g.publicFeed(link) {
			if g.cfg.Dir != "" {
				os.Remove(g.feedPath(link))
			}
			continue
		}
		if item, at := g.takeFeed(link); !at.IsZero() {
			ready = append(ready, item)
			sources = slices.DeleteFunc(sources, func(s string) bool { return s == link })
			if first.IsZero() || at.Before(first) {
				first = at
			}
		}
	}
	if len(ready) != 0 {
		g.logUpdate(fmt.Sprintf("Списки VPN · из проверки до подключения %d · запросов по HTTPS %d · серверы проверяем заново", len(ready), len(sources)))
	}
	return g.fetchLists(ctx, sources, ready...), first
}

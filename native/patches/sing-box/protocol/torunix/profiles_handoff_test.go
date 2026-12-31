package torunix

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestVPNPreviewHandoff(t *testing.T) {
	const profile = "hy2://test-credential@one.invalid:443"
	const subscription = "https://private.invalid/secret"
	t.Run("single use and fresh verification", func(t *testing.T) {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			preview := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Preview: true, Watch: true}}
			start := time.Now()
			for _, link := range feeds {
				preview.feedDates.Store(idOf(link), start)
				preview.offerFeed(link, []string{profile}, start)
			}
			time.Sleep(8 * time.Second)
			reject := &rejectedFeedOutbound{}
			g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto"}, direct: reject}
			allow := make(chan struct{})
			var probes atomic.Int32
			probe := func(ctx context.Context, c *candidate) bool {
				probes.Add(1)
				select {
				case <-ctx.Done():
					return false
				case <-allow:
					c.Country, c.MS, c.Score = "DE", 90, 90
					return true
				}
			}
			go g.runRanking(ctx, probe, probe)
			synctest.Wait()
			var current result
			readData(g.path("route.json"), &current)
			if current.ID != "" || probes.Load() != 1 || reject.attempts.Load() != 0 {
				t.Fatalf("unexpected verification: route=%q probes=%d downloads=%d", current.ID, probes.Load(), reject.attempts.Load())
			}
			close(allow)
			synctest.Wait()
			readData(g.path("route.json"), &current)
			var p struct{ PublicLoaded, PublicQueued, Checked, Working int }
			readData(g.path("progress.json"), &p)
			if current.Country != "DE" || p.PublicLoaded != len(feeds) || p.PublicQueued != 1 || p.Checked != 1 || p.Working != 1 || probes.Load() != 1 {
				t.Fatalf("unexpected handoff progress %+v", p)
			}
			b, _ := os.ReadFile(g.path("updates.log"))
			if !strings.Contains(string(b), "следующее обновление в "+start.Add(time.Hour).Format("15:04:05")) || strings.Contains(string(b), "test-credential") {
				t.Fatalf("wrong refresh time or leaked credentials")
			}
			for _, link := range feeds {
				if _, err := os.Stat(g.feedPath(link)); !os.IsNotExist(err) {
					t.Fatal("handoff was not consumed")
				}
			}
		})
	})
	for _, tc := range []struct {
		name string
		age  time.Duration
		want int
	}{
		{"partial", time.Second, 1}, {"expired", 61 * time.Second, 0}, {"future", -time.Minute, 0},
		{"corrupt", 0, 0}, {"forced", 0, 0}, {"private", 0, 0}, {"overlap", 0, 0}, {"changed interval", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			preview := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Preview: true, Watch: true, Links: []string{"sub+" + subscription}}}
			preview.offerFeed(subscription, []string{profile}, time.Now())
			if _, err := os.Stat(preview.feedPath(subscription)); !os.IsNotExist(err) {
				t.Fatal("saved personal subscription")
			}
			preview.feedDates.Store(idOf(feeds[0]), time.Now())
			preview.offerFeed(feeds[0], []string{profile}, time.Now().Add(-tc.age))
			out := &rejectedFeedOutbound{}
			g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Links: preview.cfg.Links}, direct: out}
			switch tc.name {
			case "corrupt":
				saveData(g.feedPath(feeds[0]), previewFeed{Started: time.Now(), Body: []byte("bad")})
			case "forced":
				saveData(g.path("refresh"), true)
			case "private":
				g.cfg.Strategy = "private"
			case "overlap":
				g.cfg.Links = []string{"sub+" + feeds[0]}
			case "changed interval":
				g.cfg.Interval = 15
			}
			ch, at := g.startupLists(context.Background())
			got := 0
			for m := range ch {
				got++
				if m.key != idOf(feeds[0]) || len(m.lines) != 1 || m.lines[0] != profile {
					t.Fatal("unexpected feed")
				}
			}
			sources, _ := g.sources()
			if got != tc.want || at.IsZero() != (tc.want == 0) || int(out.attempts.Load()) != len(sources)-tc.want {
				t.Fatalf("reused=%d downloads=%d", got, out.attempts.Load())
			}
		})
	}
}

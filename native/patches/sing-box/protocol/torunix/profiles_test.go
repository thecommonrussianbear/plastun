package torunix

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestServerLinks(t *testing.T) {
	for _, s := range []string{"socks5://host:90", "http://host:8080", "https://host:443", "trojan://secret@host:443", "hy2://pw@host:443", "tuic://id:pw@host:443", "vless://id@host:443?security=tls", "ss://aes-256-gcm:pw@host:80"} {
		if _, p := parseServer(s); p == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"vless://id@host:443", "socks://host", "http://:80", "file:///etc/passwd", "vless://id@host:443?security=reality", "tuic://id@host:443"} {
		if _, p := parseServer(s); p != nil {
			t.Fatal(s)
		}
	}
}
func TestPrivateNeverShared(t *testing.T) {
	a := "vless://private@host:443?security=tls"
	b := "trojan://other@host:443"
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "mixed", Links: []string{a}, Imported: []string{a + "#same", b, b}}, retained: map[string]string{"a": a, "b": b}, secret: map[string]bool{}}
	if n := len(g.load(context.Background(), false)); n != 2 {
		t.Fatal(n)
	}
	g.export()
	z, e := zip.OpenReader(g.archive())
	if e != nil {
		t.Fatal(e)
	}
	defer z.Close()
	f, _ := z.File[0].Open()
	defer f.Close()
	v, _ := io.ReadAll(f)
	if strings.TrimSpace(string(v)) != b {
		t.Fatal("private data included")
	}
}
func TestProfileFullSweep(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true}}
	for i := 1; i <= 61; i++ {
		g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", i))
	}
	var calls atomic.Int32
	g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
		calls.Add(1)
		c.MS = int64(100 - c.options["server_port"].(int))
		c.Score = c.MS
		c.Country = "DE"
		return true
	})
	var report struct {
		Servers []result
		Checked int
	}
	readData(g.path("routes.json"), &report)
	if calls.Load() != 61 || report.Checked != 61 || len(report.Servers) != 61 || report.Servers[0].MS != 39 {
		t.Fatal(calls.Load(), report.Checked)
	}
}
func TestProfileRotationAndCountry(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Country: "NL", Strategy: "private", Links: []string{"trojan://pw@host:10", "trojan://pw@host:20", "trojan://pw@host:40"}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.rank(ctx, func(_ context.Context, c *candidate) bool {
			c.MS = int64(c.options["server_port"].(int))
			c.Score = c.MS
			c.Country = "NL"
			if c.MS == 10 {
				c.Country = "DE"
			}
			return true
		})
	}()
	defer func() { cancel(); <-done }()
	wait := func(ms int64) {
		until := time.Now().Add(4 * time.Second)
		for time.Now().Before(until) {
			var row result
			readData(g.path("route.json"), &row)
			if row.MS == ms {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("unexpected selection", ms)
	}
	wait(20)
	if e := os.WriteFile(g.path("next"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	wait(40)
}
func TestProfileRetainedWhileInUse(t *testing.T) {
	c := &candidate{scope: adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())}
	closed := false
	c.scope.Add(func() error { closed = true; return nil })
	c.users.Add(1)
	c.close()
	if closed {
		t.Fatal("closed during use")
	}
	c.release()
	if !closed {
		t.Fatal("leak")
	}
}
func TestNoEmptyArchive(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}, retained: map[string]string{"one": "trojan://pw@host:443"}}
	g.export()
	if _, err := os.Stat(g.archive()); err != nil {
		t.Fatal(err)
	}
	delete(g.retained, "one")
	g.export()
	if _, err := os.Stat(g.archive()); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
func TestFailedProbeRemovesStaleScore(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true, Links: []string{"trojan://pw@host:443"}}}
	g.rank(context.Background(), func(_ context.Context, c *candidate) bool { c.Score = 10; c.MS = 10; return true })
	if len(g.previous) != 1 {
		t.Fatal("missing initial score")
	}
	g.rank(context.Background(), func(_ context.Context, c *candidate) bool { return false })
	if len(g.previous) != 0 {
		t.Fatal("failed route still prioritized")
	}
}
func TestProtocolOptions(t *testing.T) {
	_, a := parseServer("hy2://u:p@example.org:443?obfs=salamander&obfs-password=test")
	if a["password"] != "u:p" || a["obfs"].(fields)["password"] != "test" {
		t.Fatal(a)
	}
	_, b := parseServer("tuic://id:pass@example.org:443?congestion_control=bbr&udp_relay_mode=quic")
	if b["congestion_control"] != "bbr" || b["udp_relay_mode"] != "quic" {
		t.Fatal(b)
	}
}
func TestOrigins(t *testing.T) {
	link := "trojan://secret@example.org:443"
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Imported: []string{link}}, cache: map[string][]string{}, secret: map[string]bool{}}
	for _, feed := range feeds {
		g.cache[idOf(feed)] = []string{link, link + "#duplicate"}
	}
	pool := g.load(context.Background(), false)
	if len(pool) != 1 || len(pool[0].origins) != len(feeds) {
		t.Fatal("unexpected source counts")
	}
}

func TestContinuousPreviewRefresh(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true, Watch: true, Links: []string{"trojan://test@host:443"}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var calls atomic.Int32
	go func() {
		defer close(done)
		g.rank(ctx, func(_ context.Context, c *candidate) bool {
			c.Country = "DE"
			c.MS = int64(calls.Add(1))
			c.Score = c.MS
			return true
		})
	}()
	defer func() { cancel(); <-done }()
	for i := 1; i <= 2; i++ {
		deadline := time.Now().Add(4 * time.Second)
		for {
			var rows map[string]map[string]int64
			readData(g.path("countries.json"), &rows)
			if rows["DE"]["trojan"] == int64(i) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("missing preview pass", i)
			}
			time.Sleep(time.Millisecond * 20)
		}
		if i == 1 {
			if err := os.WriteFile(g.path("refresh"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := os.Stat(g.path("route.json")); !os.IsNotExist(err) {
		t.Fatal("preview changed live route")
	}
}

func TestOfflinePreviewPreservesWorkingPool(t *testing.T) {
	dir := t.TempDir()
	link := "trojan://pass@example.org:443"
	kind, p := parseServer(link)
	b, _ := json.Marshal(p)
	id := idOf(kind + string(b))[:16]
	saveData(filepath.Join(dir, "verified.json"), map[string]string{id: link})
	g := &profiles{cfg: ProfileOptions{Dir: dir, Preview: true, Mode: "auto"}}
	original := feeds
	feeds = nil
	defer func() { feeds = original }()
	called := false
	g.rank(context.Background(), func(context.Context, *candidate) bool { called = true; return false })
	if !called || g.retained[id] != link {
		t.Fatal("offline check discarded working route")
	}
	var rows map[string]string
	readData(g.path("verified.json"), &rows)
	if rows[id] != link {
		t.Fatal("disk cache lost")
	}
}

func TestEarlyReportBeforeSlowPeer(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true, Links: []string{"trojan://pw@host:10", "trojan://pw@host:20"}}}
	var observed atomic.Bool
	g.rank(context.Background(), func(ctx context.Context, c *candidate) bool {
		if c.options["server_port"].(int) == 20 {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				var r struct{ Checked, Working, Total int }
				readData(g.path("routes.json"), &r)
				if r.Checked == 1 && r.Working == 1 && r.Total == 2 {
					observed.Store(true)
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		c.MS = 10
		c.Score = 10
		c.Country = "DE"
		return true
	})
	if !observed.Load() {
		t.Fatal("first successful probe waited for its peer")
	}
}

func TestLiveImportMergedOnce(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "mixed", Links: []string{"trojan://private@host:10"}}, secret: map[string]bool{}}
	saveData(g.path("import-next.json"), []string{"trojan://private@host:10", "trojan://other@host:20", "trojan://other@host:20"})
	if !g.takeImports() || g.takeImports() {
		t.Fatal("import not consumed once")
	}
	pool := g.load(context.Background(), false)
	if len(pool) != 2 || !pool[0].private || pool[1].private {
		t.Fatal("duplicate or privacy regression")
	}
}

func TestTransportParameters(t *testing.T) {
	for _, kind := range []string{"httpupgrade", "h2", "http", "ws", "grpc"} {
		_, p := parseServer("vless://id@example.org:443?security=tls&type=" + kind + "&host=site.example&path=%2Ftest&serviceName=test")
		tr, ok := p["transport"].(fields)
		expected := kind
		if kind == "h2" {
			expected = "http"
		}
		if !ok || tr["type"] != expected || !p["tls"].(fields)["enabled"].(bool) {
			t.Fatal(kind, tr)
		}
		if kind != "grpc" && tr["path"] != "/test" {
			t.Fatal(tr)
		}
		if kind == "httpupgrade" && tr["host"] != "site.example" {
			t.Fatal(tr)
		}
	}
	raw := base64.StdEncoding.EncodeToString([]byte(`{"add":"example.org","port":"443","id":"id","tls":"tls","net":"grpc","path":"/stream"}`))
	_, p := parseServer("vmess://" + raw)
	if p == nil || p["transport"].(fields)["service_name"] != "stream" {
		t.Fatal(p)
	}
	if _, p := parseServer("vless://id@example.org:443?security=tls&type=unsupported"); p != nil {
		t.Fatal("unexpected fallback")
	}
}

func TestIncrementalRanking(t *testing.T) {
	rows := []result{{ID: "old1", Score: 10}, {ID: "old2", Score: 30}, {ID: "slow", Score: 90}, {ID: "equal", Score: 10}, {ID: "fast", Score: 1}}
	mergeReports(rows, 2)
	for i, want := range []string{"fast", "old1", "equal", "old2", "slow"} {
		if rows[i].ID != want {
			t.Fatal(rows)
		}
	}
	mergeReports(rows, len(rows))
	if reportInterval(0) != time.Second || reportInterval(100000) != 10*time.Second {
		t.Fatal("bad reporting interval")
	}
}

func TestFailureHistoryAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	original := feeds
	feeds = nil
	defer func() { feeds = original }()
	links := map[string]string{}
	for _, link := range []string{"trojan://pass@example.org:443", "trojan://pass@example.net:443"} {
		kind, p := parseServer(link)
		b, _ := json.Marshal(p)
		links[idOf(kind + string(b))[:16]] = link
	}
	saveData(filepath.Join(dir, "verified.json"), links)
	for i, want := range []int{2, 2, 2, 2, 1} {
		g := &profiles{cfg: ProfileOptions{Dir: dir, Preview: true, Mode: "auto"}}
		g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
			c.Country, c.MS = "DE", 50
			return i == 2 || (i != 1 && c.raw == "trojan://pass@example.org:443")
		})
		if len(g.retained) != want {
			t.Fatalf("pass %d: retained %d, want %d", i, len(g.retained), want)
		}
	}
}

func TestRefreshDelayAndStaleNotification(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "mixed", Interval: 45, Imported: []string{"trojan://new@host:20"}}}
	if g.refreshDelay() != time.Minute {
		t.Fatal("offline retry delayed")
	}
	g.cfg.Strategy = "eco"
	if g.refreshDelay() != 3*time.Minute {
		t.Fatal("eco retry")
	}
	g.cache = map[string][]string{"feed": {"trojan://pw@host:443"}}
	if g.refreshDelay() != 45*time.Minute {
		t.Fatal("custom interval lost")
	}
	saveData(g.path("import-next.json"), []string{"trojan://old@host:10", "trojan://old@host:10"})
	if !g.takeImports() || len(g.cfg.Imported) != 2 || g.cfg.Imported[0] != "trojan://new@host:20" {
		t.Fatal("stale import replaced current settings")
	}
}

func TestRefreshWhileSweeping(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Preview: true, Strategy: "private"}}
	for i := 1; i <= 6; i++ {
		g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", i))
	}
	var count atomic.Int32
	var delayed atomic.Bool
	g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
		n := count.Add(1)
		if n == 1 {
			saveData(g.path("refresh"), true)
		}
		if n > 2 {
			if _, err := os.Stat(g.path("refresh")); err == nil {
				delayed.Store(true)
			}
		}
		c.Country = "DE"
		c.MS = 50
		return true
	})
	if count.Load() != 6 || delayed.Load() {
		t.Fatal("refresh blocked or queue restarted")
	}
}

func TestIndependentTraceFallback(t *testing.T) {
	for _, primary := range []string{"", "ip=127.0.0.1\nloc=FR", "ip=1.1.1.1\nloc=--", "ip=::ffff:100.64.0.1\nloc=FR"} {
		var calls []string
		ip, code, ms := routeTrace(context.Background(), func(ctx context.Context, target string) string {
			calls = append(calls, target)
			if target == traceURL {
				return primary
			}
			return "{\"ip\":\"1.1.1.1\",\"cc\":\"de\"}"
		})
		if ip != "1.1.1.1" || code != "DE" || ms < 1 || len(calls) != 2 || calls[1] != backupTraceURL {
			t.Fatal(ip, code, calls)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	routeTrace(ctx, func(_ context.Context, u string) string {
		if u != traceURL {
			t.Fatal("unnecessary fallback")
		}
		return "loc=NL\nip=8.8.8.8"
	})
	cancel()
	routeTrace(ctx, func(context.Context, string) string { t.Fatal("request after cancellation"); return "" })
}

// Run the production monitor on a virtual clock. Real socket/resource checks
// are separate; here outages and recovery must not stall future sweeps.
func TestThreeDayRouteRecovery(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Strategy: "private", Dir: dir, Links: []string{"trojan://pw@host:443"}}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		done := make(chan struct{})
		var probes atomic.Int32
		go func() {
			defer close(done)
			g.rank(ctx, func(_ context.Context, c *candidate) bool {
				probes.Add(1)
				elapsed := time.Since(start)
				c.Country = "NL"
				c.MS, c.Score = 40, 40
				return elapsed < 24*time.Hour || elapsed >= 25*time.Hour
			})
		}()
		for _, sample := range []struct {
			at time.Duration
			up bool
		}{
			{23 * time.Hour, true}, {24*time.Hour + 10*time.Minute, false},
			{25*time.Hour + 10*time.Minute, true}, {72 * time.Hour, true},
		} {
			time.Sleep(sample.at - time.Since(start))
			synctest.Wait()
			var row result
			readData(g.path("route.json"), &row)
			if (row.Protocol == "trojan") != sample.up {
				t.Fatalf("at %s: %+v", sample.at, row)
			}
		}
		cancel()
		<-done
		if n := probes.Load(); n < 2000 || n > 25000 {
			t.Fatalf("unexpected probe count: %d", n)
		}
		if files, _ := filepath.Glob(filepath.Join(dir, ".profile-*")); len(files) != 0 {
			t.Fatal("temporary files leaked")
		}
	})
}

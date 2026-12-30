package torunix

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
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
	var stats map[string]map[string]int64
	readData(g.path("countries.json"), &stats)
	if stats["DE"]["_manual:trojan"] != 99 || stats["DE"]["trojan"] != 39 {
		t.Fatal(stats)
	}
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

func TestConnectBeforeSlowListAndQuality(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "mixed", Country: "NL", Dir: dir, Links: []string{
			"trojan://pw@host:11", "trojan://pw@host:22", "trojan://pw@host:33", "vless://user@host:77",
		}}, cache: map[string][]string{}, secret: map[string]bool{}}
		lists := make(chan listResult)
		done := make(chan struct{})
		go func() {
			defer close(done)
			g.connectFirst(context.Background(), 4, lists, func(ctx context.Context, c *candidate) bool {
				n := c.options["server_port"].(int)
				c.Country = "NL"
				if n == 11 {
					c.Country = "DE"
				}
				if n == 33 {
					<-ctx.Done()
					return false
				}
				time.Sleep(time.Duration(n) * time.Millisecond)
				c.Score = int64(n)
				c.MS = c.Score
				return true
			})
		}()
		time.Sleep(15 * time.Millisecond)
		synctest.Wait()
		g.mu.RLock()
		connected := g.active != nil
		g.mu.RUnlock()
		if connected {
			t.Fatal("country filter ignored")
		}
		time.Sleep(15 * time.Millisecond)
		synctest.Wait()
		var row result
		readData(g.path("route.json"), &row)
		if row.MS != 22 || row.Country != "NL" || row.Protocol != "trojan" {
			t.Fatalf("first route not available before feed completion: %+v", row)
		}
		close(lists)
		<-done
		g.active.close()
	})
}

func TestConnectFromFirstSubscriptionWithPin(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Mode: "trojan", Dir: t.TempDir(), Strategy: "private", Links: []string{"sub+https://one.example", "sub+https://two.example"}}, cache: map[string][]string{}, secret: map[string]bool{}}
	key := idOf("https://one.example")
	lines := []string{"trojan://pw@host:10", "trojan://pw@host:20", "vmess://invalid"}
	g.cache[key] = lines
	id := g.load(context.Background(), false)[1].ID
	g.cfg.Rules = []string{"pin:" + id}
	delete(g.cache, key)
	lists := make(chan listResult, 1)
	lists <- listResult{key, lines}
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.connectFirst(context.Background(), 2, lists, func(ctx context.Context, c *candidate) bool {
			if c.ID != id {
				t.Error("probed unpinned server")
			}
			c.MS = 42
			return true
		})
	}()
	until := time.Now().Add(2 * time.Second)
	var row result
	for time.Now().Before(until) {
		readData(g.path("route.json"), &row)
		if row.ID == id {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(lists)
	<-done
	if row.ID != id {
		t.Fatal("waited for second subscription")
	}
	g.active.close()
}

func TestColdStartWithoutGeoIP(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/starter"
	if err := os.WriteFile(path, []byte("trojan://pw@host:20\nvless://id@host:443?security=tls\n"), 0600); err != nil {
		t.Fatal(err)
	}
	g := &profiles{cfg: ProfileOptions{Mode: "mixed", Dir: dir, Starter: path}}
	g.readStarter()
	g.connectFirst(context.Background(), 2, nil, func(ctx context.Context, c *candidate) bool { return true })
	if g.active == nil || g.active.Protocol != "vless" || g.active.IP != "" {
		t.Fatal("no provisional route")
	}
	g.active.close()
	for _, cfg := range []ProfileOptions{{Mode: "mixed", Strategy: "private"}, {Mode: "manual"}, {Mode: "trojan"}} {
		cfg.Starter = path
		h := &profiles{cfg: cfg}
		h.readStarter()
		if len(h.starters) > 0 {
			t.Fatal("disallowed starter loaded")
		}
	}
}

type initialOutbound struct{ adapter.Outbound }

func (initialOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	a, b := net.Pipe()
	b.Close()
	return a, nil
}
func TestEarlyTrafficWaitsForTunnel(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: dir}, firstRoute: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := g.DialContext(ctx, "tcp", M.Socksaddr{}); err != context.Canceled {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			conn, err := g.DialContext(context.Background(), "tcp", M.Socksaddr{})
			if err == nil {
				conn.Close()
			}
			done <- err
		}()
		synctest.Wait()
		if len(done) > 0 {
			t.Fatal("request failed before the first route")
		}
		c := &candidate{live: initialOutbound{}}
		g.selectRoute(c)
		g.selectRoute(c)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if c.users.Load() != 0 {
			t.Fatal("leaked connection")
		}
	})
}

func TestMixedTorEvidence(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Mode: "mixed", Dir: t.TempDir()}}
	c := &candidate{result: result{ID: "tor", Protocol: "tor"}}
	file := g.path("tor-verified.json")
	g.recordTorTrace(c, "")
	g.recordTorTrace(&candidate{result: result{ID: "other", Protocol: "vless"}}, "8.8.8.8")
	g.cfg.Preview = true
	g.recordTorTrace(c, "8.8.8.8")
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("false positive")
	}
	g.cfg.Preview = false
	g.recordTorTrace(c, "8.8.8.8")
	data, err := os.ReadFile(file)
	if err != nil || strings.TrimSpace(string(data)) != "true" {
		t.Fatal("expected anonymous Tor evidence")
	}
}

func TestLateTorInReports(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "mixed", Dir: dir, Strategy: "private"}, tor: initialOutbound{}}
		for port := 1; port <= 12; port++ {
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", port))
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		var attempts atomic.Int32
		go func() {
			defer close(done)
			g.rank(ctx, func(_ context.Context, c *candidate) bool {
				if c.ID == "tor" {
					if attempts.Add(1) == 1 {
						return false
					}
					c.Country = "NL"
					c.MS = 7
				} else {
					time.Sleep(11 * time.Second)
					c.Country = "DE"
					c.MS = 90
				}
				c.Score = c.MS
				return true
			})
		}()
		time.Sleep(65 * time.Second)
		synctest.Wait()
		var rows struct {
			Servers []result
			Sources map[string]int
		}
		var countries map[string]map[string]int64
		readData(g.path("routes.json"), &rows)
		readData(g.path("countries.json"), &countries)
		cancel()
		<-done
		if len(rows.Servers) != 13 || rows.Sources["Tor"] != 1 || countries["NL"]["tor"] != 7 {
			t.Fatalf("late Tor absent or duplicated: %d %+v %+v", len(rows.Servers), rows.Sources, countries)
		}
	})
}

func TestBlockedTorNotProbed(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Mode: "mixed", Rules: []string{"block:tor"}}, tor: initialOutbound{}}
	if len(g.load(context.Background(), false)) != 0 {
		t.Fatal("blocked Tor in probe pool")
	}
}

func TestRetryAfterStatusWriteFailure(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Mode: "mixed", Dir: filepath.Join(t.TempDir(), "missing")}}
	c := &candidate{result: result{ID: "tor", Protocol: "tor"}}
	g.selectRoute(c)
	g.recordTorTrace(c, "8.8.8.8")
	if g.last != "" || g.torVerified.Load() {
		t.Fatal("failed write cached as success")
	}
	if err := os.Mkdir(g.cfg.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	g.selectRoute(c)
	g.recordTorTrace(c, "8.8.8.8")
	var row result
	var verified bool
	readData(g.path("route.json"), &row)
	readData(g.path("tor-verified.json"), &verified)
	if row.ID != "tor" || !verified {
		t.Fatal("failed status never retried")
	}
}

// Exercise the actual ranking loop without sending thousands of network requests.
func TestLargeRankingRefresh(t *testing.T) {
	const count = 20000
	dir := t.TempDir()
	g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "mixed", Strategy: "private"}}
	for i := 1; i <= count; i++ {
		g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://fixture@host.invalid:%d", i))
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		defer func() { cancel(); <-done }()
		var calls atomic.Int32
		go func() {
			defer close(done)
			g.rank(ctx, func(_ context.Context, c *candidate) bool {
				calls.Add(1)
				c.Country = "DE"
				c.MS = int64(count + 1 - c.options["server_port"].(int))
				c.Score = c.MS
				return true
			})
		}()
		for pass := 1; pass <= 2; pass++ {
			if pass > 1 {
				saveData(g.path("refresh"), true)
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			var report struct {
				Checked, Total, Working int
				Servers                 []result
			}
			readData(g.path("routes.json"), &report)
			if report.Checked != count || report.Total != count || report.Working != count || len(report.Servers) != count || calls.Load() != int32(pass*count) {
				t.Fatalf("pass %d: checked %d, total %d, working %d, calls %d", pass, report.Checked, report.Total, report.Working, calls.Load())
			}
			for i, row := range report.Servers {
				if row.MS != int64(i+1) {
					t.Fatalf("wrong order at %d", i)
				}
			}
			if _, err := os.Stat(g.archive()); !os.IsNotExist(err) {
				t.Fatal("private list exported")
			}
		}
	})
}

func TestFastestVerifiedRoute(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Mode: "auto", Strategy: "auto"}}
	slow := &candidate{result: result{ID: "a", Country: "AU", Protocol: "vless", SpeedKbps: 500, MS: 20, Score: 10}}
	fast := &candidate{result: result{ID: "b", Country: "AU", Protocol: "vless", SpeedKbps: 1900, MS: 80, Score: 70}}
	overseas := &candidate{result: result{ID: "c", Country: "DE", Protocol: "trojan", SpeedKbps: 4000, MS: 90}}
	if !g.faster(fast, slow) || !g.faster(overseas, fast) || !g.eligible(overseas) {
		t.Fatal("global throughput")
	}
	g.cfg.Country = "au"
	if g.eligible(overseas) || !g.eligible(fast) {
		t.Fatal("country boundary")
	}
	stats := map[string]map[string]int64{}
	for _, c := range []*candidate{slow, fast, slow, overseas} {
		recordCountry(stats, c)
	}
	if stats["AU"]["_speed:vless"] != 1900 || stats["AU"]["vless"] != 80 {
		t.Fatal(stats)
	}
	g.cfg.Strategy = "latency"
	if !g.faster(slow, fast) {
		t.Fatal("latency override")
	}
}

func TestSwitchThreshold(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Strategy: "auto"}}
	a, b := &candidate{}, &candidate{}
	a.SpeedKbps = 1000
	for _, speed := range []int64{0, 900, 1000, 1099, 1100, 1150} {
		b.SpeedKbps = speed
		if g.shouldSwitch(b, a) != (speed >= 1100) {
			t.Fatal(speed)
		}
	}
}
func TestPersonalConfirmedFailures(t *testing.T) {
	link := "trojan://pw@host:10"
	cfg := ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true, Links: []string{link, "trojan://pw@host:20"}}
	for i := 0; i < 4; i++ {
		g := &profiles{cfg: cfg}
		g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
			c.MS = 30
			c.Country = "AU"
			return i >= 2 && c.raw != link
		})
		if g.removed[idOf(link)] != (i == 3) {
			t.Fatal(i, g.removed)
		}
	}
}

func TestFailureUsesFastestRemainingInCountry(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Strategy: "private", Country: "AU", Dir: dir}}
		for _, port := range []int{10, 20, 30, 40} {
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", port))
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var failed atomic.Bool
		go g.rank(ctx, func(_ context.Context, c *candidate) bool {
			n := c.options["server_port"].(int)
			c.Country = "AU"
			if n == 40 {
				c.Country = "DE"
			}
			c.SpeedKbps = map[int]int64{10: 500, 20: 1000, 30: 1600, 40: 5000}[n]
			c.MS = int64(n)
			c.Score = c.MS
			return !(failed.Load() && n == 30)
		})
		synctest.Wait()
		var row result
		readData(g.path("route.json"), &row)
		if row.MS != 30 {
			t.Fatal(row)
		}
		failed.Store(true)
		g.failures.Store(3)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		row = result{}
		readData(g.path("route.json"), &row)
		if row.Country != "AU" || row.SpeedKbps != 1000 {
			t.Fatal(row)
		}
		var report map[string]map[string]int64
		readData(g.path("countries.json"), &report)
		if report["AU"]["_speed:trojan"] != 1000 {
			t.Fatal(report)
		}
		cancel()
	})
}

// Synchronize probe completions so scheduler order cannot change the baseline.
func TestAutomaticSpeedSwitch(t *testing.T) {
	for _, country := range []string{"", "AU"} {
		t.Run("country_"+country, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Country: country}}
				release := map[int]chan struct{}{}
				for _, port := range []int{10, 20, 30, 40} {
					g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", port))
					release[port] = make(chan struct{})
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var down atomic.Bool
				go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
					port := c.options["server_port"].(int)
					select {
					case <-release[port]:
					case <-ctx.Done():
						return false
					}
					c.Country = "AU"
					if port == 40 {
						c.Country = "DE"
					}
					c.SpeedKbps = map[int]int64{10: 1000, 20: 1099, 30: 1100, 40: 1500}[port]
					c.MS = int64(port)
					c.Score = c.MS
					return !down.Load() || port != 30 && port != 40
				})
				expect := func(speed int64) {
					t.Helper()
					synctest.Wait()
					var route result
					readData(g.path("route.json"), &route)
					if route.SpeedKbps != speed || country != "" && route.Country != country {
						t.Fatalf("wanted %d Kbps in %q, got %+v", speed, country, route)
					}
					t.Logf("%s %d Kbps", route.Country, route.SpeedKbps)
				}
				close(release[10])
				expect(1000)
				close(release[20])
				expect(1000)
				close(release[30])
				expect(1100)
				close(release[40])
				if country == "" {
					expect(1500)
				} else {
					expect(1100)
				}
				down.Store(true)
				g.failures.Store(3)
				time.Sleep(2 * time.Second)
				if country == "" {
					expect(1100)
					g.failures.Store(3)
					time.Sleep(2 * time.Second)
				}
				expect(1099)
			})
		})
	}
}

func TestPreviewUsesStarterWithoutPublicFeeds(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/starter"
	if err := os.WriteFile(path, []byte("vless://id@host:443?security=tls\n"), 0600); err != nil {
		t.Fatal(err)
	}
	g := &profiles{cfg: ProfileOptions{Mode: "auto", Preview: true, Dir: dir, Starter: path}}
	g.readStarter()
	pool := g.load(context.Background(), false)
	if len(pool) != 1 || pool[0].Source != "starter" {
		t.Fatal("empty offline preview")
	}
}

func TestFeedFairness(t *testing.T) {
	var pool []*candidate
	for _, src := range []string{"starter", "starter", "starter", "a", "a", "b"} {
		c := &candidate{}
		c.Source = src
		pool = append(pool, c)
	}
	interleaveSources(pool)
	for i, src := range []string{"starter", "a", "b", "starter", "a", "starter"} {
		if pool[i].Source != src {
			t.Fatalf("source at %d: %s", i, pool[i].Source)
		}
	}
}

func TestLiveCountrySurvivesPartialSweep(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
	g.active = &candidate{result: result{Country: "DE", Protocol: "vless", MS: 2478}}
	rows := map[string]map[string]int64{"AU": {"trojan": 120}}
	g.publishCountries(rows)
	var report map[string]map[string]int64
	readData(g.path("countries.json"), &report)
	if report["DE"]["vless"] != 2478 || report["AU"]["trojan"] != 120 || rows["DE"] != nil {
		t.Fatal(report, rows)
	}
	g.active = nil
	g.publishCountries(rows)
	report = nil
	readData(g.path("countries.json"), &report)
	if report["DE"] != nil {
		t.Fatal("lost route still present")
	}
}

// Exercise the actual outbound dial path, including failure accounting, while
// keeping the endpoints deterministic and independent of public VPN services.
type recoveryEndpoint struct {
	adapter.Outbound
	port    int
	stage   *atomic.Int32
	reserve bool
}

func (e recoveryEndpoint) up() bool {
	return e.port == 10 && e.stage.Load() == 0 || e.port == 20 && (e.reserve || e.stage.Load() >= 2)
}
func (e recoveryEndpoint) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	if !e.up() {
		return nil, net.ErrClosed
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		var data [1]byte
		if _, err := io.ReadFull(b, data[:]); err == nil {
			b.Write([]byte{byte(e.port), data[0]})
		}
	}()
	return a, nil
}

func TestVPNReconnectTraffic(t *testing.T) {
	for _, country := range []string{"", "DE"} {
		for _, reserve := range []bool{true, false} {
			t.Run(fmt.Sprintf("country_%s_ready_%t", country, reserve), func(t *testing.T) {
				dir := t.TempDir()
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					var stage atomic.Int32
					g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Country: country, Strategy: "private", Links: []string{"trojan://pw@host:10", "trojan://pw@host:20"}}, checkNow: make(chan struct{}, 1)}
					go g.rank(ctx, func(_ context.Context, c *candidate) bool {
						port := c.options["server_port"].(int)
						ep := recoveryEndpoint{port: port, stage: &stage, reserve: reserve}
						if c.live == nil {
							c.live = ep
						}
						c.MS = int64(port)
						c.Score = c.MS
						c.Country = "DE"
						if port == 20 && country == "" {
							c.Country = "NL"
						}
						return ep.up()
					})
					synctest.Wait()
					exchange := func() int {
						conn, err := g.DialContext(ctx, "tcp", M.Socksaddr{})
						if err != nil {
							return -1
						}
						defer conn.Close()
						if _, err = conn.Write([]byte{73}); err != nil {
							return -2
						}
						var data [2]byte
						if _, err = io.ReadFull(conn, data[:]); err != nil || data[1] != 73 {
							return -3
						}
						return int(data[0])
					}
					if got := exchange(); got != 10 {
						t.Fatal("initial route", got)
					}
					if reserve {
						stage.Store(2)
					} else {
						stage.Store(1)
					}
					for i := 0; i < 3; i++ {
						if exchange() != -1 {
							t.Fatal("dead server accepted traffic")
						}
					}
					synctest.Wait()
					if !reserve {
						if g.active != nil {
							t.Fatal("dead route still advertised")
						}
						stage.Store(2)
					}
					result := make(chan int, 1)
					go func() { result <- exchange() }()
					select {
					case got := <-result:
						if got != 20 {
							t.Fatal("no traffic through replacement", got)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("reconnect deadline missed")
					}
					if country != "" && g.active.Country != country {
						t.Fatal("country changed")
					}
				})
			})
		}
	}
}

func TestVPNSweepContinuity(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private"}}
		const total = 32
		permits := make(chan struct{}, 4)
		seen := make(chan string, total*2)
		for i := 1; i <= total; i++ {
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", i))
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var speed atomic.Int64
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			select {
			case <-ctx.Done():
				return false
			case <-permits:
			}
			c.Country = "PL"
			c.MS = 25
			c.Score = 25
			c.SpeedKbps = speed.Load()
			seen <- c.ID
			return true
		})
		ids := map[string]bool{}
		var last string
		for batch := 1; batch <= total/4; batch++ {
			synctest.Wait()
			time.Sleep(1200 * time.Millisecond)
			speed.Store(int64(1000 * batch))
			for i := 0; i < 4; i++ {
				permits <- struct{}{}
			}
			synctest.Wait()
			var progress struct{ Pass, Checked, Total, Working int }
			readData(g.path("progress.json"), &progress)
			var r result
			readData(g.path("route.json"), &r)
			if progress.Pass != 1 || progress.Checked != batch*4 || progress.Working != batch*4 || progress.Total != total || r.ID == last || r.SpeedKbps != speed.Load() {
				t.Fatalf("batch %d: %+v %+v", batch, progress, r)
			}
			last = r.ID
			for len(seen) > 0 {
				id := <-seen
				if ids[id] {
					t.Fatal("repeated probe", id)
				}
				ids[id] = true
			}
			t.Logf("pass 1: %d/%d, %d kbps", progress.Checked, total, r.SpeedKbps)
		}
		if len(ids) != total {
			t.Fatal(len(ids))
		}
		logData, err := os.ReadFile(g.path("switches.log"))
		if err != nil || strings.Count(string(logData), "лучше по рейтингу") < 7 {
			t.Fatal(string(logData), err)
		}
	})
}

func TestVPNIncrementalCountries(t *testing.T) {
	t.Run("two_misses", checkVPNCountryTwoMisses)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private"}}
		speedGate := make(chan struct{})
		codes := []string{"PL", "AU", "DE", "PL"}
		gates := make([]chan struct{}, len(codes))
		for i := range codes {
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", i+1))
			gates[i] = make(chan struct{})
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			i := c.options["server_port"].(int) - 1
			select {
			case <-ctx.Done():
				return false
			case <-gates[i]:
			}
			c.Country = codes[i]
			if i == 0 {
				c.MS = 20
				c.onVerified(c.result)
				select {
				case <-speedGate:
				case <-ctx.Done():
					return false
				}
			}
			c.SpeedKbps = int64(1000 * (i + 1))
			c.MS = 20
			c.Score = 20
			return true
		})
		for i, code := range codes {
			close(gates[i])
			if i == 0 {
				synctest.Wait()
				var early map[string]map[string]int64
				readData(g.path("countries.json"), &early)
				if len(early) != 1 || early["PL"]["trojan"] != 20 || early["PL"]["_speed:trojan"] != 0 {
					t.Fatalf("before speed test: %v", early)
				}
				close(speedGate)
			}
			synctest.Wait()
			var stats map[string]map[string]int64
			readData(g.path("countries.json"), &stats)
			if len(stats) != min(i+1, 3) || stats[code]["_speed:trojan"] != int64(1000*(i+1)) {
				t.Fatalf("after %d: %v", i+1, stats)
			}
		}
	})
}

func checkVPNCountryTwoMisses(t *testing.T) {
	dir := t.TempDir()
	for i, expected := range []bool{true, true, true, true, true, false} {
		g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Preview: true, Links: []string{"trojan://pw@host:1", "trojan://pw@host:2", "trojan://pw@host:3"}}}
		g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
			port := c.options["server_port"].(int)
			c.MS = 10
			c.Score = 10
			c.Country = "PL"
			c.SpeedKbps = int64(1000 * port)
			if port == 3 {
				c.Country = "DE"
				return i != 2
			}
			return i == 0 || i == 3 && port == 1
		})
		var stats map[string]map[string]int64
		readData(g.path("countries.json"), &stats)
		if (stats["PL"] != nil) != expected || i == 3 && stats["PL"]["_speed:trojan"] != 1000 {
			t.Fatalf("pass %d: %v", i+1, stats)
		}
	}
}

func TestVPNGeoOutage(t *testing.T) {
	t.Run("live_progress", checkGeoProgress)
	dir := t.TempDir()
	cfg := ProfileOptions{Dir: dir, Mode: "auto", GeoIP: dir + "/geoip", GeoIP6: dir + "/geoip6"}
	for path, body := range map[string]string{
		cfg.GeoIP:  "# fixture\n1,10,AA\n134744064,134744319,US\n150000000,155000000,PL\n200000000,200000100,DE",
		cfg.GeoIP6: "# geoip6\n2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n2a00::,2a00::ffff,NL\n",
	} {
		if e := os.WriteFile(path, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for ip, want := range map[string]string{"8.8.8.0": "US", "8.8.8.255": "US", "8.8.9.0": "", "2001:4860::8888": "US", "2a00::1": "NL", "0.0.0.1": "AA", "11.235.194.0": "DE"} {
		if got := cfg.lookupCountry(ip); got != want {
			t.Fatalf("%s: %q not %q", ip, got, want)
		}
	}
	for _, tc := range []struct {
		name, primary, second, canary, ip, code string
		ok                                      bool
	}{
		{"local", `{"ip":"8.8.8.8"}`, "", "", "8.8.8.8", "US", true},
		{"backup", "", `{"ip":"1.1.1.1","cc":"au"}`, "", "1.1.1.1", "AU", true},
		{"unknown", `{"ip":"1.1.1.1"}`, "", "", "1.1.1.1", "", true},
		{"offline services", "", "", "success\n", "", "", true},
		{"portal", "", "", "<html>success</html>", "", "", false},
		{"dead", "", "", "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, cc, ms := cfg.verifyRoute(context.Background(), func(_ context.Context, url string) string {
				switch url {
				case traceURL:
					return tc.primary
				case backupTraceURL:
					return tc.second
				case connectivityURL:
					return tc.canary
				}
				t.Fatal(url)
				return ""
			})
			if ip != tc.ip || cc != tc.code || (ms > 0) != tc.ok {
				t.Fatal(ip, cc, ms)
			}
			if tc.ok {
				c := &candidate{result: result{IP: ip, Country: cc, MS: ms, Protocol: "vless"}}
				g := &profiles{cfg: cfg}
				if !g.eligible(c) {
					t.Fatal("automatic route lost")
				}
				g.cfg.Country = "US"
				if g.eligible(c) != (cc == "US") {
					t.Fatal("country restriction violated")
				}
			}
		})
	}
}

// Hold the rest of a real-sized list while the UI reads the first eight results.
func checkGeoProgress(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: dir, Strategy: "private"}}
		for i := 1; i <= 1612; i++ {
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", i))
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var calls atomic.Int32
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			n := calls.Add(1)
			if n > 8 {
				<-ctx.Done()
				return false
			}
			if n > 4 {
				time.Sleep(1100 * time.Millisecond)
			}
			c.IP, c.Country, c.MS = g.cfg.verifyRoute(ctx, func(_ context.Context, target string) string {
				if n == 1 && target == connectivityURL {
					return "success"
				}
				if target == backupTraceURL {
					if n == 2 {
						return `{"ip":"8.8.8.8","cc":"DE"}`
					}
					if n == 3 {
						return `{"ip":"1.1.1.1","cc":"PL"}`
					}
				}
				return ""
			})
			c.Score = c.MS
			if n == 1 {
				c.SpeedKbps = 1000
			}
			return c.MS > 0
		})
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		var stats struct{ Checked, Total, Working, Countries, Failed, Unknown int }
		readData(g.path("progress.json"), &stats)
		if stats.Checked != 8 || stats.Total != 1612 || stats.Working != 3 || stats.Countries != 2 || stats.Failed != 5 || stats.Unknown != 1 {
			t.Fatalf("%+v", stats)
		}
		var route result
		readData(g.path("route.json"), &route)
		if route.ID == "" || route.Country != "" || route.SpeedKbps != 1000 {
			t.Fatalf("unknown route not selected in Auto: %+v", route)
		}
		var countries map[string]map[string]int64
		readData(g.path("countries.json"), &countries)
		if len(countries) != 2 || countries["DE"] == nil || countries["PL"] == nil {
			t.Fatal(countries)
		}
		t.Logf("Проверено %d/%d · Работают %d · Стран %d · Ошибок %d", stats.Checked, stats.Total, stats.Working, stats.Countries, stats.Failed)
	})
}

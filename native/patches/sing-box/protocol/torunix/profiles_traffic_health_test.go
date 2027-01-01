package torunix

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// After admission, every monitoring origin disappears. A real application
// exchange still succeeds. Losing the peer itself must still force failover.
func TestVPNActiveProbeOutage(t *testing.T) {
	t.Run("limited transfer", TestVPNLimitedTransfer)
	t.Run("slow download", TestVPNDownloadDeadline)
	t.Run("network handoff", TestVPNNetworkRatings)
	t.Run("network selection", TestVPNNetworkCountry)
	t.Run("application traffic", checkVPNActiveTrafficEvidence)
	for _, country := range []string{"", "DE"} {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g := &profiles{
				cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Country: country,
					Links: []string{"hy2://pw@host:10", "hy2://pw@host:20"}},
				checkNow: make(chan struct{}, 1),
			}
			var stage atomic.Int32
			var checkMu sync.Mutex
			go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
				if c.live != nil {
					checkMu.Lock()
					defer checkMu.Unlock()
					c.details = ""
					c.probes = &g.probes
					return g.cfg.verifyVPN(ctx, c, func(context.Context, string, int64) probeReply {
						return probeReply{reason: "сервис проверки HTTP 503"}
					})
				}
				port := c.options["server_port"].(int)
				c.live = recoveryEndpoint{port: port, stage: &stage, reserve: true}
				c.MS, c.Score, c.Country = int64(port), int64(port), "DE"
				c.SpeedKbps = 20000 / int64(port)
				return true
			})
			synctest.Wait()
			dst := M.ParseSocksaddr("private-app.invalid:443")
			exchange := func(want byte) {
				conn, err := g.DialContext(ctx, "tcp", dst)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err := conn.Write([]byte{73}); err != nil {
					t.Fatal(err)
				}
				var data [2]byte
				if _, err := io.ReadFull(conn, data[:]); err != nil || data != [2]byte{want, 73} {
					t.Fatal(data, err)
				}
			}
			exchange(10)
			g.mu.RLock()
			active := g.active
			g.mu.RUnlock()
			for _, fresh := range []bool{true, false} {
				time.Sleep(21 * time.Second)
				synctest.Wait()
				checkMu.Lock()
				uncertain := active.uncertain
				checkMu.Unlock()
				if g.active != active || !uncertain || g.recentTraffic(active) != fresh {
					t.Fatalf("incorrect retention for country %q, fresh=%v", country, fresh)
				}
			}
			b, err := os.ReadFile(g.path("vpn-checks.log"))
			if err != nil || !strings.Contains(string(b), "приложения получали данные") ||
				!strings.Contains(string(b), "нет подтверждения обрыва") || strings.Contains(string(b), "private-app") {
				t.Fatalf("incorrect or unsafe health diagnostic: %s (%v)", b, err)
			}
			exchange(10)
			stage.Store(1)
			time.Sleep(time.Millisecond)
			for i := 0; i < 3; i++ {
				if conn, err := g.DialContext(ctx, "tcp", dst); err == nil {
					conn.Close()
					t.Fatal("broken route still accepted traffic")
				}
			}
			synctest.Wait()
			exchange(20)
			if g.active == active || g.active.Country != "DE" {
				t.Fatal("real interruption did not select a verified backup")
			}
		})
	}
}

func checkVPNActiveTrafficEvidence(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: dir, Country: "PL"}}
		c := &candidate{result: result{ID: "vpn", Protocol: "vless", Country: "PL", IP: "8.8.8.8"},
			live: recoveryEndpoint{}, uncertain: true}
		g.selectRoute(c)
		a, b := net.Pipe()
		defer b.Close()
		flow := &observedConn{poolConn: &poolConn{Conn: a, release: func() {}}, delivery: g.delivery,
			report: func(ok bool) { g.observe(c, "test.invalid", ok) }}
		defer flow.Close()
		read := func() {
			go b.Write([]byte{1})
			if n, err := flow.Read(make([]byte, 1)); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
		if g.recentTraffic(c) {
			t.Fatal("opening a connection was treated as receiving data")
		}
		read()
		time.Sleep(31 * time.Second)
		if g.recentTraffic(c) {
			t.Fatal("stale transfer counted")
		}
		read()
		if !g.recentTraffic(c) || g.traffic.received != 1 {
			t.Fatal("long-lived download needs fresh evidence, but only one flow")
		}
		c.confirmed = true
		if g.keepDuringOutage(c) {
			t.Fatal("traffic overrode confirmed rejection")
		}
		c.onlyEOF = true
		if !g.keepDuringOutage(c) || c.confirmed || !c.uncertain {
			t.Fatal("monitor-only EOF overrode a working transfer")
		}
		c.onlyEOF = false
		g.cfg.Rules = []string{"block:vpn"}
		if g.keepDuringOutage(c) {
			t.Fatal("traffic overrode a blocked route")
		}
		g.cfg.Rules = nil
		g.selectRoute(nil)
		g.selectRoute(c)
		read()
		if g.recentTraffic(c) {
			t.Fatal("late read credited a reselected route")
		}
		c.onlyEOF, c.confirmed = true, true
		if g.keepDuringOutage(c) {
			t.Fatal("EOF without fresh traffic retained a failed route")
		}
		same := result{ID: c.ID}
		keepVerifiedLocation(c.result, &same)
		if same.IP != c.IP || same.Country != c.Country {
			t.Fatal("transient geolocation failure erased verified location")
		}
		for _, next := range []result{{ID: c.ID, IP: "1.1.1.1"}, {ID: c.ID, Country: "DE"}, {ID: "other"}} {
			keepVerifiedLocation(c.result, &next)
			if g.eligible(&candidate{result: next}) {
				t.Fatal("unverified or mismatched country accepted", next)
			}
		}
	})
}

func TestSubsecondDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
		c := &candidate{result: result{Protocol: "vless", ID: "active"}, live: initialOutbound{}}
		g.selectRoute(c)
		g.delivery.received()
		time.Sleep(100 * time.Millisecond)
		g.observe(c, "failed.test", false)
		if g.recentTraffic(c) {
			t.Fatal("stale delivery counted")
		}
		time.Sleep(100 * time.Millisecond)
		g.delivery.received()
		if !g.recentTraffic(c) {
			t.Fatal("response after failure was suppressed by one-second clock")
		}
		c.confirmed, c.onlyEOF = true, true
		if !g.keepDuringOutage(c) {
			t.Fatal("monitor EOF retired the active download")
		}
	})
}

func TestBurstBoundary(t *testing.T) {
	for _, delay := range []time.Duration{2 * time.Second, 11 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			c := &candidate{result: result{ID: "active", Protocol: "vless"}}
			g := &profiles{active: c}
			g.observe(c, "early.test", false)
			time.Sleep(9 * time.Second)
			g.observe(c, "ok.test", true)
			time.Sleep(delay)
			burst := func() {
				for _, name := range []string{"one.test", "two.test", "three.test"} {
					g.observe(c, name, false)
				}
			}
			burst()
			if !g.broken.Load() {
				t.Fatal("missed burst")
			}
			if g.beginBurstRecheck(c) != (delay <= 10*time.Second) {
				t.Fatalf("wrong delivery age at %s", delay)
			}
			burst()
			if g.beginBurstRecheck(c) {
				t.Fatal("consumed the same delivery twice")
			}
		})
	}
}

func TestLimitedNeedsPayload(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Country: "PL"}}
	c := &candidate{result: result{ID: "vpn", Protocol: "vless", Country: "PL", IP: "8.8.8.8", Limited: true}, live: recoveryEndpoint{}, confirmed: true, onlyEOF: true}
	g.selectRoute(c)
	d := g.delivery
	d.received()
	if !g.recentTraffic(c) || g.keepDuringOutage(c) {
		t.Fatal("headers kept a limited route")
	}
	d.bulk.Store(time.Since(d.start).Nanoseconds() + 1)
	if !g.keepDuringOutage(c) {
		t.Fatal("lost active download")
	}
}

package torunix

import (
	"context"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestVPNNetworkRatings(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var mobile atomic.Bool
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Strategy: "private", Dir: dir, Links: []string{"hy2://pw@host:10", "hy2://pw@host:20", "hy2://pw@host:30"}}, linkChanged: make(chan struct{}, 1), checkNow: make(chan struct{}, 1)}
		g.detectLink = func() string {
			if mobile.Load() {
				return mobileLink
			}
			return wifiLink
		}
		g.secret = map[string]bool{}
		pool := g.load(context.Background(), false)
		if len(pool) != 3 {
			t.Fatal(len(pool))
		}
		for _, k := range []string{wifiLink, mobileLink} {
			var rows []result
			for i, c := range pool {
				r := c.result
				r.MS = int64(i+1) * 10
				r.Country = "DE"
				if i == 0 && k == wifiLink || i == 1 && k == mobileLink {
					r.SpeedKbps = 2000
				} else {
					r.SpeedKbps = 100
				}
				rows = append(rows, r)
			}
			saveData(g.path(k+"-routes.json"), map[string]any{"Servers": rows})
			saveData(g.path(k+"-scores.json"), map[string]int64{pool[0].ID: 10, pool[1].ID: 20, pool[2].ID: 30})
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var calls atomic.Int32
		var stall atomic.Bool
		probe := func(ctx context.Context, c *candidate) bool {
			calls.Add(1)
			port := c.options["server_port"].(int)
			if port == 30 || stall.Load() && port == 20 {
				<-ctx.Done()
				return false
			}
			c.MS, c.Score, c.Country = 10, 10, "DE"
			c.SpeedKbps = 100
			if mobile.Load() && port == 20 || !mobile.Load() && port == 10 {
				c.SpeedKbps = 2000
			}
			return true
		}
		go g.runRanking(ctx, probe, nil)
		expect := func(want int) {
			t.Helper()
			synctest.Wait()
			g.mu.RLock()
			defer g.mu.RUnlock()
			if want < 0 {
				if g.active != nil {
					t.Fatal("unverified cache used")
				}
				return
			}
			if g.active == nil || g.active.ID != pool[want].ID {
				t.Fatalf("want route %d, calls %d", want, calls.Load())
			}
		}
		expect(0)
		g.InterfaceUpdated(ctx)
		expect(0)
		if calls.Load() != 3 {
			t.Fatal("background sweep missing")
		}
		mobile.Store(true)
		g.InterfaceUpdated(ctx)
		expect(1)
		mobile.Store(false)
		g.InterfaceUpdated(ctx)
		expect(0)
		stall.Store(true)
		mobile.Store(true)
		g.InterfaceUpdated(ctx)
		expect(-1)
		time.Sleep(301 * time.Millisecond)
		expect(0)
		cancel()
		synctest.Wait()
		log, _ := os.ReadFile(g.path("updates.log"))
		if !strings.Contains(string(log), "Wi-Fi → мобильная сеть") || !strings.Contains(string(log), "мобильная сеть → Wi-Fi") {
			t.Fatal("network history missing")
		}
	})
}

func TestVPNNetworkCountry(t *testing.T) {
	g := &profiles{link: wifiLink, cfg: ProfileOptions{Country: "DE", Rules: []string{"block:b"}}}
	order := g.preferredOrder([]result{{Protocol: "vless", ID: "a", MS: 1, Country: "PL"}, {Protocol: "vless", ID: "b", MS: 2, Country: "DE"}, {Protocol: "vless", ID: "c", MS: 3, Country: "DE"}})
	if len(order) != 1 || order["c"] != 1 {
		t.Fatal(order)
	}
	if runtime.GOOS == "linux" && (desktopLink("wwan0", 1) != mobileLink || desktopLink("wlp3s0", 1) != wifiLink || desktopLink("eth0", 1) != wiredLink) {
		t.Fatal("interface classification")
	}
}

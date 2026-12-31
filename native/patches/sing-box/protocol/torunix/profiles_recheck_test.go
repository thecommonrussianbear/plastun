package torunix

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type recheckProgress struct {
	Pass, Checked, Total, Working, Failed, Unstable, Countries int
}

// No manual refresh, new subscription or user interaction. The first two
// services time out for 92 of 100 proxies. Only 30 can reach both alternatives.
func TestVPNBackgroundRecheck(t *testing.T) {
	for _, preview := range []bool{false, true} {
		t.Run(fmt.Sprintf("preview=%t", preview), func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cfg := ProfileOptions{Mode: "auto", Strategy: "private", Dir: dir, Preview: preview, Watch: true}
				for port := 1; port <= 100; port++ {
					cfg.Links = append(cfg.Links, fmt.Sprintf("trojan://pw@host:%d", port))
				}
				g := &profiles{cfg: cfg}
				var attempts [101]atomic.Int32
				probe := func(ctx context.Context, c *candidate) bool {
					if c.MS > 0 {
						return true
					} // a health probe on the live route
					port := c.options["server_port"].(int)
					attempts[port].Add(1)
					return cfg.verifyVPN(ctx, c, func(_ context.Context, target string, n int64) probeReply {
						if port <= 8 {
							return probeReply{reason: "туннель EOF"}
						}
						if port <= 38 {
							switch target {
							case backupTraceURL:
								return probeReply{body: `{"ip":"8.8.8.8","cc":"DE"}`, ms: 140}
							case sampleURL:
								return probeReply{body: strings.Repeat("x", int(n)), ms: 200}
							}
						}
						return probeReply{reason: "HTTPS таймаут"}
					})
				}
				go g.runRanking(ctx, probe, probe)
				synctest.Wait()
				read := func() recheckProgress {
					var p recheckProgress
					readData(g.path("progress.json"), &p)
					if p.Checked != p.Working+p.Failed+p.Unstable || p.Total != 100 || p.Pass != 1 {
						t.Fatalf("invalid progress %+v", p)
					}
					return p
				}
				// Preview intentionally paces new work. Observe the instant the
				// initial sweep finishes, before the first retry becomes due.
				for i := 0; i < 99 && read().Checked < 100; i++ {
					time.Sleep(50 * time.Millisecond)
					synctest.Wait()
				}
				if before := read(); before.Checked != 100 || before.Failed != 8 || before.Unstable != 92 || before.Working != 0 {
					t.Fatalf("unexpected initial result %+v", before)
				}
				time.Sleep(20 * time.Second)
				synctest.Wait()
				if after := read(); after.Checked != 100 || after.Working != 30 || after.Failed != 8 || after.Unstable != 62 || after.Countries != 1 {
					t.Fatalf("retries missing or double counted %+v", after)
				}
				for port := 1; port <= 100; port++ {
					want := int32(2)
					if port <= 8 {
						want = 1
					}
					if n := attempts[port].Load(); n != want {
						t.Fatalf("port %d tried %d times", port, n)
					}
				}
				var r result
				readData(g.path("route.json"), &r)
				if preview && r.Protocol != "" || !preview && r.Country != "DE" {
					t.Fatal("unexpected route", r)
				}
				log, _ := os.ReadFile(g.path("updates.log"))
				if !strings.Contains(string(log), "повторно проверено 92, из них заработали 30") || strings.Contains(string(log), "pw@") {
					t.Fatalf("bad summary %q", log)
				}
				for _, want := range []string{"первая проверка · таймаут без подтверждения — 92", "повторная проверка · таймаут без подтверждения — 62", "три отказа туннеля — 8", "Firefox · ответ принят 0 · таймаутов 92 · обрывов 8", "ident · ответ принят 30 · таймаутов 62 · обрывов 8", "GitHub · ответ принят 30 · таймаутов 62"} {
					if !strings.Contains(string(log), want) {
						t.Fatalf("missing %q in update journal %q", want, log)
					}
				}
				cancel()
			})
		})
	}
}

func TestVPNRecheckDuringSweep(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		cfg := ProfileOptions{Mode: "auto", Strategy: "private", Dir: dir}
		for port := 1; port <= 100; port++ {
			cfg.Links = append(cfg.Links, fmt.Sprintf("trojan://pw@host:%d", port))
		}
		g := &profiles{cfg: cfg}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			if c.options["server_port"].(int) == 1 {
				if c.MS > 0 || c.recheck {
					c.Country, c.MS, c.Score = "DE", 70, 70
					return true
				}
				c.uncertain, c.problem = true, "DNS"
				return false
			}
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
			}
			return false
		})
		time.Sleep(8 * time.Second)
		synctest.Wait()
		var p recheckProgress
		var r result
		readData(g.path("progress.json"), &p)
		readData(g.path("route.json"), &r)
		if p.Pass != 1 || p.Checked >= 100 || p.Working != 1 || p.Unstable != 0 || p.Failed+1 != p.Checked || r.Country != "DE" {
			t.Fatal("did not recover inside the first sweep", p, r)
		}
	})
}

func TestVPNRecheckRequiresContent(t *testing.T) {
	for _, ipOnly := range []bool{false, true} {
		c := &candidate{recheck: true}
		ok := (ProfileOptions{}).verifyVPN(context.Background(), c, func(_ context.Context, target string, n int64) probeReply {
			if target == backupTraceURL || ipOnly && target == traceURL {
				return probeReply{body: `{"ip":"8.8.8.8"}`}
			}
			return probeReply{reason: "туннель EOF"}
		})
		if ok || c.confirmed || !c.uncertain {
			t.Fatalf("inconclusive response accepted or deleted, ipOnly=%v", ipOnly)
		}
	}
}

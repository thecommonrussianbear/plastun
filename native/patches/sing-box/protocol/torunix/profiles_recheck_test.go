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
					cfg.Links = append(cfg.Links, fmt.Sprintf("hy2://pw@host:%d", port))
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
			cfg.Links = append(cfg.Links, fmt.Sprintf("hy2://pw@host:%d", port))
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

func TestPrioritizePartialHTTPS(t *testing.T) {
	now := time.Now()
	silent := &candidate{result: result{ID: "silent"}}
	partial := &candidate{result: result{ID: "partial"}, services: probeMarks{1}}
	waiting := &candidate{result: result{ID: "waiting"}, services: probeMarks{1}}
	q := recheckQueue{{at: now, original: silent}, {at: now, original: partial}, {at: now.Add(time.Minute), original: waiting}}
	retry := q.take()
	if !retry.retryPartial || retry.ID != "partial" || q.take().ID != "silent" || q[0].original != waiting {
		t.Fatal("incorrect retry order")
	}
	if (ProfileOptions{}).verifyVPN(context.Background(), retry, func(ctx context.Context, url string, n int64) probeReply {
		if url == backupTraceURL {
			return probeReply{body: `{"ip":"8.8.8.8"}`}
		}
		return probeReply{reason: "TCP таймаут"}
	}) || !strings.Contains(retry.details, "лимит раунда=7s") {
		t.Fatal(retry.details)
	}
}

func TestSlowVPNHandshake(t *testing.T) {
	if !(probeMarks{timedMark + 2}).handshakeTimeout() || (probeMarks{timedMark}).handshakeTimeout() {
		t.Fatal("distinguish TLS from TCP timeouts")
	}
	for _, cfg := range []ProfileOptions{{Mode: "manual"}, {Strategy: "private"}} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			ok := cfg.verifyVPN(ctx, &candidate{}, func(ctx context.Context, target string, n int64) probeReply {
				select {
				case <-ctx.Done():
					return probeReply{reason: "TLS таймаут"}
				case <-time.After(5 * time.Second):
				}
				if target == connectivityURL {
					return probeReply{body: "success", ms: 5000}
				}
				return probeReply{body: `{"ip":"8.8.8.8"}`, ms: 5000}
			})
			if !ok {
				t.Fatal("dropped a valid HTTPS response after a slow handshake")
			}
		})
	}
}

func TestPartialVPNStillTriesIndependentOrigin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 21*time.Second)
		defer cancel()
		c := &candidate{}
		ok := (ProfileOptions{Mode: "manual"}).verifyVPN(ctx, c, func(ctx context.Context, target string, n int64) probeReply {
			switch target {
			case connectivityURL:
				return probeReply{body: "success", ms: 100}
			case traceURL, backupTraceURL, sampleURL:
				<-ctx.Done()
				return probeReply{reason: "туннель таймаут"}
			}
			if probeServices[probeIndex(target)].kind == locationCheck {
				time.Sleep(3 * time.Second)
				body := "8.8.8.8"
				switch target {
				case whoURL:
					body = `{"success":true,"ip":"8.8.8.8"}`
				case bunURL:
					body = `{"origin":"8.8.8.8"}`
				}
				return probeReply{body: body, ms: 3000}
			}
			return probeReply{reason: "туннель EOF"}
		})
		if !ok || c.IP != "8.8.8.8" {
			t.Fatal(c.details)
		}
	})
}

func TestStarterBudgetAcrossSources(t *testing.T) {
	cfg := ProfileOptions{Mode: "auto"}
	c := &candidate{result: result{Protocol: "vless", Source: "starter"}}
	if !cfg.extendedProbe(c) {
		t.Fatal("starter has short timeout")
	}
	c.Source = "public"
	if cfg.extendedProbe(c) {
		t.Fatal("ordinary probes slowed down")
	}
	c.origins = []string{"starter"}
	if !cfg.extendedProbe(c) {
		t.Fatal("lost starter timing during merge")
	}
	c.Protocol = "tor"
	if cfg.extendedProbe(c) {
		t.Fatal("extended VPN timeout applied to Tor")
	}
}

func TestRecoveryRespectsCooldownAndSkipsBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q recheckQueue
		makeCandidate := func(id string) *candidate { return &candidate{result: result{ID: id}, raw: "hy2://pw@host:443"} }
		for _, id := range []string{"first", "second"} {
			q.add(makeCandidate(id), time.Time{}, false)
		}
		q.addRecovery(makeCandidate("winner"), time.Now().Add(45*time.Second), false)
		time.Sleep(44 * time.Second)
		if c := q.take(); c.ID != "first" {
			t.Fatal(c.ID)
		}
		time.Sleep(time.Second)
		if c := q.take(); c.ID != "winner" || !c.recheck {
			t.Fatal(c.ID)
		}
		if c := q.take(); c.ID != "second" {
			t.Fatal(c.ID)
		}
	})
}

func TestLateTimeoutPriority(t *testing.T) {
	now := time.Now()
	q := recheckQueue{}
	for _, mark := range []byte{timedMark, timedMark + 4, 1, timedMark + 5} {
		q = append(q, recheckEntry{at: now, original: &candidate{result: result{ID: fmt.Sprint(mark)}, services: probeMarks{mark}}})
	}
	for _, mark := range []byte{1, timedMark + 4, timedMark + 5, timedMark} {
		c := q.take()
		if c.ID != fmt.Sprint(mark) || c.retryPartial != (mark == 1) || c.services != (probeMarks{}) {
			t.Fatal(c.ID)
		}
	}
}

func TestPublicShuffleUnstartedOnly(t *testing.T) {
	makeOne := func(id string) *candidate {
		return &candidate{result: result{Protocol: "vless", ID: id, Source: "feed"}}
	}
	pool := []*candidate{makeOne("running"), makeOne("a"), makeOne("personal"), makeOne("b"), makeOne("import"), makeOne("c")}
	pool[2].private = true
	pool[4].Source = "import"
	n := shufflePublicVPN(pool[1:], func(n int, swap func(int, int)) { swap(0, n-1) })
	if n != 3 {
		t.Fatal(n)
	}
	for i, id := range []string{"running", "c", "personal", "b", "import", "a"} {
		if pool[i].ID != id {
			t.Fatal(i, pool[i].ID)
		}
	}
}

func TestFingerprintIdentity(t *testing.T) {
	base := "vless://user@one.test:443?security=reality&sni=site.test&pbk=key&sid=01"
	g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: t.TempDir()}, secret: map[string]bool{}, cache: map[string][]string{}}
	for _, fp := range []string{"firefox", "edge", "chrome", "qq"} {
		g.starters = append(g.starters, base+"&fp="+fp)
	}
	pool := g.load(context.Background(), false)
	if len(pool) != 1 || pool[0].options["tls"].(fields)["utls"].(fields)["fingerprint"] != "firefox" {
		t.Fatal("duplicate or mutated fingerprint")
	}
	id := pool[0].ID
	g.cache[idOf(feeds[0])] = []string{base + "&fp=chrome"}
	pool = g.load(context.Background(), false)
	if len(pool) != 1 || pool[0].ID != id || len(pool[0].origins) != 1 {
		t.Fatal("identity changed across sources")
	}
	for _, pair := range [][2]string{{"user", "user2"}, {"pbk=key", "pbk=key2"}, {"site.test", "other.test"}, {"sid=01", "sid=02"}, {":443", ":8443"}} {
		g.starters = append(g.starters, strings.Replace(base, pair[0], pair[1], 1))
	}
	if len(g.load(context.Background(), false)) != 6 {
		t.Fatal("different credentials or destinations merged")
	}
	g.cfg.Links = []string{base + "&fp=qq"}
	pool = g.load(context.Background(), false)
	if len(pool) != 6 || !pool[0].private || pool[0].options["tls"].(fields)["utls"].(fields)["fingerprint"] != "qq" {
		t.Fatal("personal settings lost")
	}
	g.retained = map[string]string{id: base + "&fp=edge"}
	g.export()
	if _, err := os.Stat(g.archive()); !os.IsNotExist(err) {
		t.Fatal("private alias exported")
	}
}

func TestRememberedRealityDuplicate(t *testing.T) {
	base := "vless://user@one.test:443?security=reality&sni=site.test&pbk=key&sid=01&fp="
	g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: t.TempDir()}, secret: map[string]bool{}, starters: []string{base + "android", base + "edge"}}
	check := func(fp string) {
		t.Helper()
		pool := g.load(context.Background(), false)
		if len(pool) != 1 || pool[0].options["tls"].(fields)["utls"].(fields)["fingerprint"] != fp || pool[0].raw != base+fp {
			t.Fatalf("expected one %s candidate", fp)
		}
	}
	check("edge")
	kind, opts := parseServer(base + "chrome")
	key := profileKey(kind, opts)[:16]
	g.retained = map[string]string{"old": base + "qq", key: base + "chrome"}
	check("chrome")
	g.cfg.Links = []string{base + "firefox"}
	check("firefox")
}

func TestPublicCandidate(t *testing.T) {
	c := &candidate{result: result{Source: "igareck/test", Protocol: "vless"}}
	if !c.publicCandidate() {
		t.Fatal("silent public node scheduled twice")
	}
	c.services[0] = 1
	if !c.publicCandidate() {
		t.Fatal("partial HTTPS must not trigger a second round")
	}
	c.services[0] = 0
	c.Source = "personal"
	if c.publicCandidate() {
		t.Fatal("personal retry lost")
	}
}

func TestDiscardFailedPublicCache(t *testing.T) {
	dir := t.TempDir()
	saved := feeds
	feeds = nil
	defer func() { feeds = saved }()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: dir, Preview: true, Watch: true}}
		link := "hy2://pw@example.org:443"
		kind, p := parseServer(link)
		id := profileKey(kind, p)[:16]
		saveData(g.path("verified.json"), map[string]string{id: link})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var attempts atomic.Int32
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			attempts.Add(1)
			c.uncertain = true
			c.services[0] = 1
			return false
		})
		time.Sleep(7 * time.Second)
		synctest.Wait()
		var rows map[string]string
		readData(g.path("verified.json"), &rows)
		if attempts.Load() != 1 || rows == nil || rows[id] != "" {
			t.Fatalf("attempts=%d remaining=%d", attempts.Load(), len(rows))
		}
	})
}

func TestDeliveryQualification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &deliveryClock{vpnID: "a", start: time.Now()}
		time.Sleep(16 * time.Minute)
		d.received()
		if d.proven("a") {
			t.Fatal("idle time counted")
		}
		time.Sleep(15 * time.Minute)
		d.received()
		if d.proven("a") {
			t.Fatal("strict threshold")
		}
		time.Sleep(time.Second)
		d.received()
		if !d.proven("a") || d.proven("b") {
			t.Fatal("wrong route")
		}
	})
}
func TestProvenRetryBudget(t *testing.T) {
	dir := t.TempDir()
	saved := feeds
	feeds = nil
	defer func() { feeds = saved }()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: dir, Preview: true, Watch: true}}
		link := "hy2://pw@example.org:443"
		kind, p := parseServer(link)
		id := profileKey(kind, p)[:16]
		saveData(g.path("verified.json"), map[string]string{id: link})
		saveData(g.rankFile("proven.json"), map[string]bool{id: true})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var attempts atomic.Int32
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			attempts.Add(1)
			c.uncertain = true
			c.services[0] = 1
			return false
		})
		time.Sleep(18 * time.Second)
		synctest.Wait()
		var rows map[string]string
		readData(g.path("verified.json"), &rows)
		if attempts.Load() != 4 || rows == nil || rows[id] != "" {
			t.Fatalf("attempts=%d remaining=%d", attempts.Load(), len(rows))
		}
	})
}

func TestColdStarterRealityDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			source string
			ms     int64
			want   time.Duration
		}{{"starter", 0, 12 * time.Second}, {"starter", 55, 7 * time.Second}, {"public", 0, 3 * time.Second}} {
			c := &candidate{result: result{Source: tc.source, Protocol: "vless", MS: tc.ms}, options: fields{"server": "192.0.2.1", "tls": fields{"reality": fields{}}}}
			(ProfileOptions{Mode: "auto"}).verifyVPN(context.Background(), c, func(ctx context.Context, target string, n int64) probeReply {
				dl, _ := ctx.Deadline()
				if got := time.Until(dl); got != tc.want {
					t.Errorf("deadline %s, expected %s", got, tc.want)
				}
				<-ctx.Done()
				return probeReply{reason: "туннель таймаут"}
			})
		}
	})
}

package torunix

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// These are replies from the external providers, not verdicts. Exercise
// the production response validators, deadlines and service selection.
func controlReply(target string) probeReply {
	var body string
	switch target {
	case connectivityURL:
		body = "success\n"
	case fedoraURL:
		body = "OK\n"
	case appleURL:
		body = "<HTML><HEAD><TITLE>Success</TITLE></HEAD>\n<BODY>Success</BODY></HTML>"
	case robotsURL:
		body = "User-agent: *\r\nDisallow: /deny\r\n"
	case traceURL, backupTraceURL:
		body = `{"ip":"8.8.8.8","cc":"PL"}`
	case whoURL:
		body = `{"success":true,"ip":"8.8.8.8","country_code":"PL"}`
	case bunURL:
		body = `{"origin":"8.8.8.8"}`
	default:
		body = "8.8.8.8\n"
	}
	return probeReply{body: body, ms: 79}
}

func TestVPNPartialServiceOutage(t *testing.T) {
	t.Run("one working service and stalled second round", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			c := &candidate{congested: true}
			ok := (ProfileOptions{}).verifyVPN(ctx, c, func(tctx context.Context, u string, n int64) probeReply {
				switch u {
				case traceURL, backupTraceURL, sampleURL, sampleMirror:
					<-tctx.Done()
					return probeReply{reason: "TLS таймаут"}
				case connectivityURL:
					return controlReply(u)
				}
				time.Sleep(500 * time.Millisecond)
				return controlReply(u)
			})
			if !ok || ctx.Err() != nil || !strings.Contains(c.details, "резервные сервисы") {
				t.Fatal("no time for a backup", c.details)
			}
		})
	})
	t.Run("no location and no speed", func(t *testing.T) {
		c := &candidate{result: result{Protocol: "vless"}}
		g := &profiles{}
		fetch := func(ctx context.Context, u string, n int64) probeReply {
			if probeServices[probeIndex(u)].kind == textCheck {
				return controlReply(u)
			}
			return probeReply{reason: "сервис проверки HTTP 403"}
		}
		ctx := context.Background()
		if !g.cfg.verifyVPN(ctx, c, fetch) {
			t.Fatal(c.details)
		}
		g.cfg.enrichLocation(ctx, c, fetch)
		c.measureSpeed(ctx, false, fetch)
		if !g.eligible(c) || c.Country != "" || c.IP != "" || c.SpeedKbps != 0 || c.MS <= 0 {
			t.Fatal(c.result)
		}
		g.cfg.Country = "PL"
		if g.eligible(c) {
			t.Fatal("unlocated exit accepted for PL")
		}
	})

	for _, retry := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			g := &profiles{cfg: ProfileOptions{Country: "PL"}}
			c := &candidate{result: result{ID: "probe", Protocol: "vless"}, probes: &g.probes, congested: true, recheck: retry}
			var mu sync.Mutex
			calls := make(map[string]int)
			fetch := func(ctx context.Context, target string, n int64) probeReply {
				mu.Lock()
				calls[target]++
				mu.Unlock()
				switch target {
				case connectivityURL, traceURL, backupTraceURL, sampleURL, sampleMirror:
					<-ctx.Done()
					return probeReply{reason: "TLS таймаут"}
				case bingoURL:
					return probeReply{body: strings.Repeat("x", int(n)), ms: 100}
				default:
					return controlReply(target)
				}
			}
			at := time.Now()
			if !g.cfg.verifyVPN(ctx, c, fetch) || c.confirmed || c.uncertain || time.Since(at) > 5*time.Second || c.IP != "" || g.eligible(c) {
				t.Fatal("quorum lost or country bypass", c.details)
			}
			n := 0
			for url, count := range calls {
				if count != 1 {
					t.Fatal("duplicate service", url, count)
				}
				if probeServices[probeIndex(url)].kind == textCheck && url != connectivityURL {
					n++
				}
			}
			if n != 2 || len(calls) != 4 {
				t.Fatal("unexpected backup requests", calls)
			}
			g.cfg.enrichLocation(ctx, c, fetch)
			if !g.eligible(c) || c.IP != "8.8.8.8" || c.Country != "PL" {
				t.Fatal("eligibility without independent location", c.result)
			}
			c.measureSpeed(ctx, false, func(_ context.Context, u string, n int64) probeReply {
				if u == bingoURL {
					return probeReply{body: strings.Repeat("x", int(n)), ms: 100}
				}
				return probeReply{reason: "сервис проверки HTTP 503"}
			})
			if c.SpeedKbps != 4608 || c.Stability != 100 || c.speedOK[probeIndex(bingoURL)] != 3 {
				t.Fatal(c.details)
			}
			c.measureSpeed(ctx, false, func(_ context.Context, u string, n int64) probeReply {
				return probeReply{reason: "сервис проверки HTTP 403"}
			})
			if c.SpeedKbps != 0 || c.Stability != 0 || !g.eligible(c) || c.MS != 79 || c.uncertain {
				t.Fatal("quality affected verification", c.result)
			}
			if g.shouldSwitch(&candidate{result: result{SpeedKbps: 1}}, c) {
				t.Fatal("missing throughput counted as zero")
			}
		})
	}
}

func TestVPNTotalServiceOutage(t *testing.T) {
	t.Run("diagnostic timeline", func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
		c := &candidate{raw: "private-secret", result: result{Protocol: "vless", ID: "private-id"}, options: fields{"server": "internal.example", "server_port": 443}}
		if g.cfg.verifyVPN(context.Background(), c, func(context.Context, string, int64) probeReply { return probeReply{reason: "TCP таймаут"} }) {
			t.Fatal("unexpected success")
		}
		g.logCheck(c, 1, 1, 2, time.Second, false, false)
		data, e := os.ReadFile(g.path("vpn-checks.log"))
		if e != nil {
			t.Fatal(e)
		}
		shared, endpoint, _ := strings.Cut(strings.TrimSpace(string(data)), " | сервер=")
		if endpoint != "internal.example:443" || strings.Contains(shared, "internal.example") || strings.Contains(shared, "private-") {
			t.Fatal("unsafe log")
		}
		for _, want := range []string{"начало проверки", "бюджет раунда", "резервные сайты пропущены", "причина недоступности не установлена"} {
			if !strings.Contains(shared, want) {
				t.Fatal(want, shared)
			}
		}
	})
	for _, reason := range []string{"сервис проверки HTTP 503", "TLS таймаут", "TCP таймаут", "заголовки EOF", ""} {
		synctest.Test(t, func(t *testing.T) {
			g := &profiles{}
			for n := 0; n < 4; n++ {
				c := &candidate{result: result{ID: fmt.Sprint(n), Protocol: "vless"}, probes: &g.probes, recheck: n%2 == 1}
				ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
				ok := g.cfg.verifyVPN(ctx, c, func(tctx context.Context, u string, _ int64) probeReply {
					if strings.HasSuffix(reason, "таймаут") {
						<-tctx.Done()
					}
					return probeReply{body: "<html>blocked</html>", reason: reason}
				})
				cancel()
				if ok || !c.uncertain || c.confirmed || c.MS != 0 || c.Country != "" || c.IP != "" {
					t.Fatal("unchecked VPN admitted or definitively rejected", c.details)
				}
				count := 0
				for i, v := range c.services {
					if v != 0 {
						count++
					}
					if g.probes.paused(i) > 0 {
						t.Fatal("all-failing route poisoned global selection", reason)
					}
				}
				if count < 2 || count > 6 || reason == "TCP таймаут" && count != 2 {
					t.Fatal("excessive retry fan-out", reason, count)
				}
			}
		})
	}
	// Never accept a single origin or multiple IP echoes as independent proof.
	for _, only := range []string{connectivityURL, traceURL, "ip-only"} {
		c := &candidate{}
		ok := (ProfileOptions{}).verifyVPN(context.Background(), c, func(_ context.Context, u string, _ int64) probeReply {
			if u == only || only == "ip-only" && probeServices[probeIndex(u)].kind == locationCheck {
				return controlReply(u)
			}
			return probeReply{reason: "сервис проверки HTTP 403"}
		})
		if ok || !c.uncertain || c.confirmed {
			t.Fatal("single service or IP-only quorum", only, c.details)
		}
	}
}

func TestVPNServiceRecovery(t *testing.T) {
	t.Run("service response validation", checkVPNServiceValidation)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: dir}}
		var stats serviceStats
		firefox := probeIndex(connectivityURL)
		verify := func(id string, blocked bool) *candidate {
			c := &candidate{probes: &g.probes, result: result{ID: id}}
			if !g.cfg.verifyVPN(context.Background(), c, func(_ context.Context, u string, n int64) probeReply {
				if u == connectivityURL && blocked {
					return probeReply{reason: "сервис проверки HTTP 503"}
				}
				if u == sampleURL || u == sampleMirror {
					return probeReply{body: strings.Repeat("x", int(n)), ms: 50}
				}
				return controlReply(u)
			}) {
				t.Fatal(c.details)
			}
			stats.add(c)
			return c
		}
		for _, id := range []string{"a", "a", "a", "b"} {
			verify(id, true)
		}
		if g.probes.paused(firefox) != 0 {
			t.Fatal("retries on one profile counted as independent")
		}
		verify("c", true)
		if g.probes.paused(firefox) != servicePause || verify("d", false).services[firefox] != 0 {
			t.Fatal("broken provider selected during pause")
		}
		g.logServices(1, stats)
		raw, err := os.ReadFile(g.path("updates.log"))
		if err != nil || !strings.Contains(string(raw), "Firefox · ответ принят 0") || !strings.Contains(string(raw), "временно исключён") {
			t.Fatal(string(raw), err)
		}
		time.Sleep(servicePause)
		if verify("e", false).services[firefox] != 1 || g.probes.paused(firefox) != 0 {
			t.Fatal("provider not restored after cooldown")
		}
		g.probes.record(firefox, "e", false, true, false)
		if g.probes.paused(firefox) == 0 {
			t.Fatal("ignored HTTP 429")
		}
		// No successful proof through one proxy can clear another instance's pause.
		if other := (&servicePool{}).paused(firefox); other != 0 {
			t.Fatal("health leaked between profiles instances")
		}
	})
}

func checkVPNServiceValidation(t *testing.T) {
	hosts := map[string]bool{}
	for i, s := range probeServices {
		host := probeHost(i)
		if !strings.HasPrefix(s.url, "https://") || hosts[host] || host == "" || i != probeIndex(s.url) || !strings.Contains(probeLabel(s.url), host) {
			t.Fatal("invalid service", s)
		}
		hosts[host] = true
		if s.kind == textCheck && !s.validContent(controlReply(s.url).body) {
			t.Fatal(s.name)
		}
		if s.kind == locationCheck {
			if ip, _ := s.location(controlReply(s.url).body); ip != "8.8.8.8" {
				t.Fatal("rejected valid response", s.name)
			}
			for _, bad := range []string{"127.0.0.1", "10.1.1.1", "8.8.8.8,1.1.1.1", `{"origin":"127.0.0.1"}`, "<html>OK</html>"} {
				if ip, _ := s.location(bad); ip != "" {
					t.Fatal("accepted invalid IP", s.name, bad)
				}
			}
		}
		if s.validContent("<html>blocked</html>") {
			t.Fatal("accepted block page", s.name)
		}
	}
	if len(hosts) < 15 {
		t.Fatal("too few providers")
	}
	if probeServices[probeIndex(sseURL)].validContent(strings.Repeat("x", 102400)) {
		t.Fatal("wrong digest accepted")
	}
}

func TestVPNTransportDiversity(t *testing.T) {
	makeOne := func(proto, kind string) *candidate {
		return &candidate{result: result{Protocol: proto, Source: "feed"}, options: fields{"transport": fields{"type": kind}}}
	}
	pool := []*candidate{makeOne("vless", "tcp"), makeOne("vless", "tcp"), makeOne("vless", "ws"), makeOne("shadowsocks", ""), makeOne("hysteria2", ""), makeOne("vless", "grpc")}
	last := pool[1]
	diversifyVPN(pool)
	if pool[5] != last {
		t.Fatal("transport starvation")
	}
	var stats serviceStats
	c := pool[0]
	c.services.note(probeReply{url: traceURL, reason: "туннель таймаут"})
	c.services.note(probeReply{url: connectivityURL, reason: "туннель таймаут"})
	stats.trackRoute(c, false)
	q := recheckQueue{}
	q.add(c, time.Time{}, false)
	retry := q.take()
	if !retry.retryHandshake || stats.routes["vless/tcp"].tunnel != 1 {
		t.Fatal("wrong timeout classification")
	}
	cfg := ProfileOptions{}
	if !cfg.verifyVPN(context.Background(), retry, func(ctx context.Context, url string, n int64) probeReply {
		if url == sampleURL {
			return probeReply{body: strings.Repeat("x", int(n))}
		}
		return controlReply(url)
	}) || !strings.Contains(retry.details, "лимит раунда=7s") {
		t.Fatal(retry.details)
	}
}

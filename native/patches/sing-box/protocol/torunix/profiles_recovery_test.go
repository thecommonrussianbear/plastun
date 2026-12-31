package torunix

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Real VLESS framing, authentication and an independently authenticated
// HTTPS exchange. Only the transport between client and server is in memory.
type localVLESS struct {
	adapter.Outbound
	N.UDPConnectionHandlerEx
	server  *vless.Service[int]
	client  *vless.Client
	address string
	reject  atomic.Bool
}

func (v *localVLESS) NewConnectionEx(ctx context.Context, c net.Conn, _, dst M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	if v.reject.Load() && dst.Fqdn != "check.test" {
		var buf [4096]byte
		c.Read(buf[:])
		return
	}
	remote, err := net.DialTimeout("tcp", v.address, 2*time.Second)
	if err != nil {
		return
	}
	defer remote.Close()
	go func() { io.Copy(remote, c); remote.Close() }()
	io.Copy(c, remote)
}
func (v *localVLESS) DialContext(ctx context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(4 * time.Second))
	go func() { defer b.Close(); v.server.NewConnection(ctx, b, M.Socksaddr{}, nil) }()
	return v.client.DialConn(a, dst)
}

func TestVPNRealTraffic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "verified-transfer") }))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	makeVPN := func(id string) *localVLESS {
		v := &localVLESS{address: srv.Listener.Addr().String()}
		v.server = vless.NewService[int](nil, v)
		v.server.UpdateUsers([]int{1}, []string{id}, []string{""})
		var err error
		v.client, err = vless.NewClient(id, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	a, b := makeVPN("route-a"), makeVPN("route-b")
	dir := t.TempDir()
	g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Links: []string{"hy2://pw@host:10", "hy2://pw@host:20"}}, checkNow: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	check := func(d adapter.Outbound, host string) error {
		tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", M.ParseSocksaddr(addr))
		}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
		res, err := client.Get("https://" + host + "/")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil {
			return err
		}
		if string(data) != "verified-transfer" {
			return errors.New("wrong payload")
		}
		return nil
	}
	go func() {
		defer close(done)
		g.rank(ctx, func(_ context.Context, c *candidate) bool {
			v := a
			c.SpeedKbps = 2000
			if c.options["server_port"].(int) == 20 {
				v = b
				c.SpeedKbps = 1000
			}
			if c.live == nil {
				c.live = v
			}
			c.Country = "PL"
			c.MS = 10
			c.Score = 10
			return check(v, "check.test") == nil
		})
	}()
	await := func(want int64) {
		for until := time.Now().Add(6 * time.Second); time.Now().Before(until); {
			var r result
			readData(g.path("route.json"), &r)
			var report struct{ Working int }
			readData(g.path("routes.json"), &report)
			if r.SpeedKbps == want && (want != 2000 || report.Working == 2) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("missing route %d", want)
	}
	await(2000)
	if err := check(g, "app.test"); err != nil {
		t.Fatal(err)
	}
	a.reject.Store(true)
	if err := check(a, "check.test"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"one.test", "two.test", "three.test"} {
		if err := check(g, host); err == nil {
			t.Fatal("expected early EOF")
		} else {
			t.Log(err)
		}
	}
	await(1000)
	if err := check(g, "app.test"); err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(g.path("switches.log"))
	if !strings.Contains(string(log), "массовые обрывы") || strings.Contains(string(log), "one.test") {
		t.Fatal(string(log))
	}
}

func TestVPNDeadPrefix(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Strategy: "private", Dir: dir}}
		for i := 1; i <= 101; i++ {
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("hy2://pw@host:%d", i))
		}
		var calls [102]atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		probe := func(ctx context.Context, c *candidate) bool {
			n := c.options["server_port"].(int)
			calls[n].Add(1)
			if n == 1 {
				<-ctx.Done()
				return false
			}
			if n <= 100 {
				time.Sleep(time.Second)
				return false
			}
			c.MS = 15
			c.Score = 15
			c.Country = "DE"
			return true
		}
		go g.runRanking(ctx, probe, probe)
		time.Sleep(7 * time.Second)
		synctest.Wait()
		var r result
		readData(g.path("route.json"), &r)
		if r.Country != "DE" {
			t.Fatal("slow peer blocked first usable VPN")
		}
		for n := 1; n <= 101; n++ {
			if calls[n].Load() != 1 {
				t.Fatalf("candidate %d called %d times", n, calls[n].Load())
			}
		}
		if g.shouldSwitch(&candidate{result: result{Score: 1}}, &candidate{result: result{Score: 100}}) {
			t.Fatal("unmeasured switch")
		}
	})
}

func TestFirstConfirmedFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Preview: true, Links: []string{"hy2://pw@host:1", "hy2://pw@host:2"}}
	for pass := 1; pass <= 3; pass++ {
		g := &profiles{cfg: cfg}
		g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
			c.Country = "NL"
			c.MS = 11
			c.Score = 11
			if c.options["server_port"].(int) == 2 {
				return true
			}
			c.Country = "PL"
			if pass == 2 {
				c.problem = "EOF"
				return false
			}
			return true
		})
		var stats map[string]map[string]int64
		readData(g.path("countries.json"), &stats)
		var report struct {
			Working int
			Servers []result
		}
		readData(g.path("routes.json"), &report)
		expected := 2
		if pass == 2 {
			expected = 1
		}
		if report.Working != expected || len(report.Servers) != expected || len(stats) != expected || stats["NL"] == nil || len(g.removed) != 0 {
			t.Fatalf("pass %d: %v %v", pass, stats, report)
		}
	}
}
func TestErrorClasses(t *testing.T) {
	for err, want := range map[error]string{io.EOF: "EOF", context.DeadlineExceeded: "таймаут", &net.DNSError{Err: "not found"}: "DNS", errors.New("TLS: certificate failed"): "TLS", errors.New("authentication failed"): "авторизация", errors.New("connection refused"): "сервер недоступен"} {
		if got := failureClass(err); got != want {
			t.Fatalf("%s: %s", err, got)
		}
	}
}

func TestIndependentStreamFailures(t *testing.T) {
	c := &candidate{}
	g := &profiles{active: c, checkNow: make(chan struct{}, 1)}
	g.observe(c, "", false)
	g.observe(c, "a", false)
	g.observe(c, "a", false)
	if g.broken.Load() {
		t.Fatal("unknown destination counted as independent")
	}
	g.traffic.since = time.Now().Add(-time.Minute)
	g.observe(c, "b", false)
	if g.failures.Load() != 1 {
		t.Fatal("old burst carried over")
	}
	g.observe(c, "a", false)
	g.observe(c, "b", false)
	if !g.broken.Load() {
		t.Fatal("missed multi-site outage")
	}
	if !streamEnded(&net.OpError{Err: syscall.ECONNRESET}) || !streamEnded(syscall.EPIPE) || streamEnded(context.Canceled) || streamEnded(net.ErrClosed) {
		t.Fatal("wrong stream classification")
	}
}

func TestDelayedSubscription(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true, Links: []string{"sub+https://example.org/list"}}}
	lists := make(chan listResult)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.scan(ctx, func(context.Context, *candidate) bool { return false }, nil, lists, 0)
	}()
	var state struct {
		Loading        bool
		Total, Checked int
	}
	for !state.Loading {
		if ctx.Err() != nil {
			t.Fatal("missing loading status")
		}
		time.Sleep(time.Millisecond)
		readData(g.path("progress.json"), &state)
	}
	select {
	case lists <- listResult{idOf("https://example.org/list"), []string{"hy2://pw@host:10"}}:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(lists)
	<-done
	readData(g.path("progress.json"), &state)
	if state.Loading || state.Total != 1 || state.Checked != 1 {
		t.Fatal(state)
	}
}

func TestSoleVPNBurstRecheck(t *testing.T) {
	for _, verified := range []bool{false, true} {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Links: []string{"hy2://pw@host:10"}}, checkNow: make(chan struct{}, 1)}
			var initial *candidate
			var rechecked bool
			go g.rank(ctx, func(_ context.Context, c *candidate) bool {
				if initial == nil {
					initial = c
				} else if initial == c {
					rechecked = true
				}
				c.MS, c.Score, c.SpeedKbps = 10, 10, 1000
				return initial == c && (!rechecked || verified)
			})
			synctest.Wait()
			c := g.active
			if c == nil {
				t.Fatal("missing initial route")
			}
			burst := func() {
				for _, host := range []string{"one.test", "two.test", "three.test"} {
					g.observe(c, host, false)
				}
				synctest.Wait()
			}
			g.observe(c, "app.test", true)
			burst()
			if !rechecked || (g.active == c) != verified {
				t.Fatalf("verified=%v rechecked=%v active=%v", verified, rechecked, g.active == c)
			}
			if verified {
				burst()
				if g.active == c {
					t.Fatal("reused stale traffic evidence")
				}
			}
		})
	}
}

func TestRecoverWinnerDuringSweep(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		links := []string{"hy2://pw@host:10"}
		for i := 11; i < 211; i++ {
			links = append(links, fmt.Sprintf("hy2://pw@host:%d", i))
		}
		g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Links: links}, checkNow: make(chan struct{}, 1)}
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			if c.raw == links[0] {
				c.MS, c.Score, c.SpeedKbps = 10, 10, 1000
				return true
			}
			select {
			case <-ctx.Done():
			case <-time.After(7 * time.Second):
			}
			c.uncertain = true
			return false
		})
		synctest.Wait()
		active := func() *candidate { g.mu.Lock(); defer g.mu.Unlock(); return g.active }
		old := active()
		if old == nil {
			t.Fatal("missing winner")
		}
		for loss := 1; loss <= 3; loss++ {
			for _, host := range []string{"one.test", "two.test", "three.test"} {
				g.observe(old, host, false)
			}
			synctest.Wait()
			if active() != nil {
				t.Fatal("failed route still active")
			}
			time.Sleep(44 * time.Second)
			synctest.Wait()
			if active() != nil {
				t.Fatal("cooldown bypassed")
			}
			time.Sleep(16 * time.Second)
			synctest.Wait()
			if current := active(); current == nil || current == old || current.ID != old.ID {
				t.Fatalf("winner not verified again in 60 seconds after loss %d", loss)
			}
			old = active()
		}
	})
}

func TestEarlyRouteCanRecover(t *testing.T) {
	owner := &candidate{raw: "hy2://pw@host:443", private: true, manual: true, origins: []string{"starter"}}
	live := owner.earlyRoute(result{ID: "early", Protocol: "hysteria2", Source: "starter"})
	owner.origins[0] = "changed"
	live.close()
	var q recheckQueue
	q.addRecovery(live, time.Time{}, false)
	q[0].at = time.Now()
	c := q.take()
	if c.raw != owner.raw || c.options["server"] != "host" || !c.private || !c.manual || c.origins[0] != "starter" || c.parent != nil || c.ID != "early" {
		t.Fatal("lost early route metadata")
	}
}

func TestRealityProbeScheduling(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var links []string
		for i, host := range []string{"one.test", "one.test", "two.test"} {
			links = append(links, fmt.Sprintf("vless://00000000-0000-4000-8000-%012d@%s:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome", i+1, host))
		}
		g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Links: links}}
		var one, two, overlap atomic.Int32
		go g.rank(ctx, func(ctx context.Context, c *candidate) bool {
			switch c.realityEndpoint().host {
			case "one.test":
				if one.Add(1) > 1 {
					overlap.Add(1)
				}
				defer one.Add(-1)
			case "two.test":
				two.Add(1)
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			return false
		})
		synctest.Wait()
		if one.Load() != 1 || two.Load() != 1 {
			t.Fatalf("first batch %d %d", one.Load(), two.Load())
		}
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		if overlap.Load() != 0 || one.Load() != 1 {
			t.Fatal("missing or simultaneous second probe")
		}
	})
}

func TestSwitchDuringDial(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		next := &candidate{result: result{ID: "second", Protocol: "hysteria2"}, live: initialOutbound{}}
		old := &candidate{result: result{ID: "first", Protocol: "vless"}}
		g := &profiles{active: old, delivery: &deliveryClock{vpnID: old.ID}}
		old.live = probeTestChannel{dial: func(context.Context, string, string) (net.Conn, error) {
			g.mu.Lock()
			g.active = next
			g.delivery = &deliveryClock{vpnID: next.ID}
			g.mu.Unlock()
			old.close()
			if cancelled {
				cancel()
			}
			return nil, io.EOF
		}}
		conn, err := g.DialContext(ctx, "tcp", M.ParseSocksaddr("example.com:443"))
		cancel()
		if cancelled {
			if conn != nil || err == nil {
				t.Fatal("retried cancelled request")
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		}
		if old.users.Load() != 0 || next.users.Load() != 0 {
			t.Fatal("leaked route reference")
		}
	}
}

func TestBackupDiversity(t *testing.T) {
	makeVPN := func(id, host string, speed int64) *candidate {
		return &candidate{result: result{Protocol: "vless", ID: id, SpeedKbps: speed}, options: fields{"server": host}}
	}
	g := &profiles{cfg: ProfileOptions{Mode: "auto"}}
	old := makeVPN("old", "192.0.2.1", 120)
	same := makeVPN("alias", "::ffff:192.0.2.1", 100)
	other := makeVPN("other", "192.0.2.2", 70)
	slow := makeVPN("slow", "192.0.2.3", 40)
	early := &candidate{parent: old, result: old.result}
	pool := []*candidate{same, slow, other}
	if g.verifiedBackup(early, pool) != other {
		t.Fatal("missed independent standby")
	}
	g.cfg.Rules = []string{"block:other"}
	if g.verifiedBackup(early, pool) != slow {
		t.Fatal("used blocked standby")
	}
	g.cfg.Rules = []string{"pin:alias"}
	if g.verifiedBackup(early, pool) != same {
		t.Fatal("ignored pin")
	}
	g.cfg.Rules = nil
	if g.verifiedBackup(early, pool[:1]) != same {
		t.Fatal("discarded only backup")
	}
	g.cooldown = map[string]time.Time{"alias": time.Now().Add(time.Minute)}
	if g.verifiedBackup(early, pool[:1]) != nil {
		t.Fatal("bypassed cooldown")
	}
}

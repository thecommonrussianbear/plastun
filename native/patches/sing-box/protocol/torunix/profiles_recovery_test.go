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
	g := &profiles{cfg: ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Links: []string{"trojan://pw@host:10", "trojan://pw@host:20"}}, checkNow: make(chan struct{}, 1)}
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
			g.cfg.Links = append(g.cfg.Links, fmt.Sprintf("trojan://pw@host:%d", i))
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
	cfg := ProfileOptions{Dir: dir, Mode: "auto", Strategy: "private", Preview: true, Links: []string{"trojan://pw@host:1", "trojan://pw@host:2"}}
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
	case lists <- listResult{idOf("https://example.org/list"), []string{"trojan://pw@host:10"}}:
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

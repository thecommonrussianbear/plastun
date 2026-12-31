package torunix

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestVPNDownloadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := downloadContext(context.Background(), 3*time.Second)
		defer stop()
		time.Sleep(2733 * time.Millisecond)
		if !beginDownloadBody(ctx) {
			t.Fatal("headers expired")
		}
		time.Sleep(4900 * time.Millisecond)
		if ctx.Err() != nil {
			t.Fatal("body shared header timeout")
		}
		time.Sleep(101 * time.Millisecond)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("unbounded read")
		}
		ctx2, stop2 := downloadContext(context.Background(), 3*time.Second)
		defer stop2()
		time.Sleep(3100 * time.Millisecond)
		synctest.Wait()
		if ctx2.Err() == nil {
			t.Fatal("unbounded headers")
		}
	})
}
func TestVPNLimitedTransfer(t *testing.T) {
	for _, pair := range [][3]string{{"192.0.2.1", "192.0.2.2", "2001:db8::1"}, {"2001:db8::1", "2001:db8::2", "192.0.2.1"}} {
		a, b, c := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1]), netip.MustParseAddr(pair[2])
		ips := []netip.Addr{a, b, netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1"), c}
		if probeAddress(ips, a) != c || selectFamily(ips, netip.Addr{}, family(c)) != c || probeAddress(ips[:2], a) != b {
			t.Fatal(pair)
		}
	}
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		g := &profiles{cfg: ProfileOptions{Dir: dir}, cooldown: map[string]time.Time{}}
		a := &candidate{result: result{Protocol: "shadowsocks", ID: "aaa", Limited: true, MS: 3878}, live: recoveryEndpoint{}}
		b := &candidate{result: result{Protocol: "vless", ID: "bbb", Limited: true, MS: 3255}, live: recoveryEndpoint{}}
		g.selectRoute(a)
		if !g.shouldSwitch(b, a) {
			t.Fatal("missing latency fallback")
		}
		a.Stability = 80
		if g.shouldSwitch(b, a) {
			t.Fatal("lower stability")
		}
		a.Stability = 0
		l, r := net.Pipe()
		defer r.Close()
		flow := &observedConn{poolConn: &poolConn{Conn: l, release: func() {}}, delivery: g.delivery, report: func(bool) {}}
		defer flow.Close()
		read := func(size int) {
			go r.Write(make([]byte, size))
			if _, err := io.ReadFull(flow, make([]byte, size)); err != nil {
				t.Fatal(err)
			}
		}
		read(23)
		if g.useful(a) {
			t.Fatal("tiny response")
		}
		read(16384)
		if !g.useful(a) || g.shouldSwitch(b, a) {
			t.Fatal("healthy traffic interrupted")
		}
		time.Sleep(31 * time.Second)
		if g.useful(a) {
			t.Fatal("stale evidence")
		}
		ok := false
		checks := 0
		test := func(ctx context.Context, c *candidate) bool { checks++; return ok }
		g.rescue(context.Background(), a, []*candidate{a, b}, test)
		if g.active != a || checks != 1 {
			t.Fatal("standby not verified")
		}
		ok = true
		g.rescue(context.Background(), a, []*candidate{a, b}, test)
		if g.active != b || checks != 2 {
			t.Fatal("degraded route retained")
		}
	})
}

func TestVPNHandshakeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		a, stopA := handshakeBudget(parent, 3*time.Second)
		defer stopA()
		b, stopB := handshakeBudget(parent, 3*time.Second)
		defer stopB()
		time.Sleep(2 * time.Second)
		handshakeReady(a)
		time.Sleep(2 * time.Second)
		if a.Err() != nil || context.Cause(b) != context.DeadlineExceeded {
			t.Fatal("deadlines leaked between requests")
		}
		time.Sleep(2 * time.Second)
		if a.Err() != context.DeadlineExceeded {
			t.Fatal("profile timeout lost")
		}
	})
}

func TestProxySetupReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		a, stop := handshakeBudget(ctx, 3*time.Second)
		defer stop()
		b, stopB := handshakeBudget(ctx, 3*time.Second)
		defer stopB()
		time.Sleep(2 * time.Second)
		proxyReady(context.WithValue(a, slowDialKey{}, 1500*time.Millisecond), 2*time.Second)
		proxyReady(b, 2*time.Second)
		time.Sleep(2 * time.Second)
		if a.Err() != nil || context.Cause(b) != context.DeadlineExceeded {
			t.Fatal("wrong reserve")
		}
		time.Sleep(3 * time.Second)
		if a.Err() != context.DeadlineExceeded {
			t.Fatal("outer limit lost")
		}
	})
}

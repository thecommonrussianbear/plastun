package torunix

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type probeTestChannel struct {
	adapter.Outbound
	dial httpsDial
}

func (p probeTestChannel) DialContext(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
	return p.dial(ctx, network, target.String())
}

func TestVPNServerDiagnostics(t *testing.T) {
	const secret = "not-for-logs"
	const host = "one.example"
	raw := "vless://" + secret + "@" + host + ":443?type=ws&security=tls&sni=secret.example&path=" + secret
	protocol, options := parseServer(raw)
	c := &candidate{raw: raw, options: options, originalHost: host, result: result{ID: "test", Protocol: protocol, Source: "personal", IP: "198.51.100.2"}}
	c.options["server"] = "192.0.2.1"
	c.live = probeTestChannel{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("probe deadline did not reach outbound")
		}
		trace := httptrace.ContextClientTrace(ctx)
		if trace == nil || trace.ConnectStart == nil {
			t.Error("missing socket trace")
			return nil, io.EOF
		}
		trace.ConnectStart("tcp4", secret)
		return nil, &net.OpError{Op: "dial", Net: "tcp4", Err: syscall.ECONNREFUSED}
	}}
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Preview: true, Watch: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if g.probe(ctx, c) || !c.confirmed {
		t.Fatal(c.details)
	}
	g.logCheck(c, 1, 3, 80, time.Millisecond, false, false)
	g.cfg.Preview = false
	c.recheck = true
	if g.probe(ctx, c) || !c.confirmed {
		t.Fatal(c.details)
	}
	g.logCheck(c, 1, 13, 80, 2*time.Millisecond, false, false)
	b, e := os.ReadFile(g.path("vpn-checks.log"))
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("missing preview or retry: %d", len(lines))
	}
	for i, line := range lines {
		shared, endpoint, has := strings.Cut(line, " | сервер=")
		if !has || endpoint != "one.example:443 → 192.0.2.1" {
			t.Fatal(line)
		}
		for _, s := range []string{host, secret, "secret.example", "vless://", "192.0.2.1", "198.51.100.2"} {
			if strings.Contains(shared, s) {
				t.Errorf("leak %s", s)
			}
		}
		for _, s := range []string{"ID " + c.logID(), "vless/ws/TLS", "три отказа туннеля", "TCP сервера · отказ в соединении", "подтверждений HTTPS=0/2", "доступно", connectivityURL, backupTraceURL} {
			if !strings.Contains(shared, s) {
				t.Fatalf("missing %q in %s", s, shared)
			}
		}
		if i == 0 && (!strings.Contains(line, traceURL) || !strings.Contains(line, "до подключения") || strings.Contains(line, sampleURL)) {
			t.Fatal(line)
		}
		if i == 1 && (!strings.Contains(line, sampleURL) || !strings.Contains(line, "повтор") || strings.Contains(line, traceURL)) {
			t.Fatal(line)
		}
	}
	c.originalHost = "invalid\nserver.example"
	if c.endpoint() != "" {
		t.Fatal("invalid host was logged")
	}
	if strings.Contains(probeLabel("https://example.org?token="+secret), secret) {
		t.Fatal("untrusted URL included")
	}
	if !strings.Contains(probeLabel(sampleMirror), "cdn.jsdelivr.net/") {
		t.Fatal("missing mirror")
	}
}

func TestVPNRequestStages(t *testing.T) {
	var timeline requestTimes
	timeline.start = time.Now()
	inner := timeline.inner()
	outer := timeline.outer()
	inner.ConnectStart("tcp4", "secret")
	if got := timeline.failure(context.DeadlineExceeded); got != "TCP таймаут" {
		t.Fatal(got)
	}
	inner.ConnectDone("tcp4", "secret", nil)
	if got := timeline.failure(io.EOF); got != "туннель EOF" || !hardProbeFailure(got) {
		t.Fatal(got)
	}
	timeline.stamp(&timeline.dial)
	if got := timeline.failure(io.EOF); got != "TLS EOF" || hardProbeFailure(got) {
		t.Fatal(got)
	}
	if got := timeline.failure(x509.HostnameError{Host: "secret.example"}); got != "TLS имя не совпадает с сертификатом" {
		t.Fatal(got)
	}
	outer.GotConn(httptrace.GotConnInfo{})
	outer.WroteRequest(httptrace.WroteRequestInfo{Err: io.EOF})
	if got := timeline.failure(io.EOF); got != "запрос EOF" {
		t.Fatal(got)
	}
	outer.WroteRequest(httptrace.WroteRequestInfo{})
	if got := timeline.failure(context.DeadlineExceeded); got != "заголовки таймаут" {
		t.Fatal(got)
	}
	outer.GotFirstResponseByte()
	timeline.status, timeline.size = 200, 123
	for _, want := range []string{"TCP +", "канал +", "TLS +", "GET +", "первый байт +", "HTTP 200", "123 Б"} {
		if !strings.Contains(timeline.describe(), want) {
			t.Fatal(timeline.describe())
		}
	}
	if got := dnsReason(&net.DNSError{Name: "secret", IsNotFound: true}); got != "имя не найдено" {
		t.Fatal(got)
	}
	if strings.Contains(probeError(errors.New("secret.invalid/token")), "secret") {
		t.Fatal("leaked raw errors")
	}
	for _, tc := range []struct{ url, body, why, expect string }{
		{connectivityURL, "portal", "", "ожидалось success"},
		{traceURL, "broken", "", "нет допустимого публичного IP"},
		{sampleURL, "abc", "", "3 из 57609 Б"},
		{sampleMirror, "", "чтение EOF", "чтение ответа · EOF"},
		{connectivityURL, "", "сервис проверки HTTP 503", "HTTP 503"},
	} {
		if !strings.Contains(serviceResult(tc.url, tc.body, tc.why, 57609), tc.expect) {
			t.Fatal(tc)
		}
	}
	// A real net/http request over an in-memory stream whose TLS peer
	// closes after the ClientHello. This is not a TCP refusal.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := &candidate{live: probeTestChannel{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); buf := make([]byte, 8192); b.Read(buf) }()
		return a, nil
	}}}
	if _, why := c.check(ctx, connectivityURL, 8192); why != "TLS EOF" || !strings.Contains(c.details, "TLS к сервису · EOF") {
		t.Fatal(why, c.details)
	}
	var stats serviceStats
	for _, reason := range []string{"TCP таймаут", "TLS таймаут", "TLS таймаут", "заголовки таймаут", "таймаут"} {
		x := &candidate{}
		x.services.note(probeReply{url: traceURL, reason: reason})
		stats.add(x)
	}
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
	g.logServices(1, stats)
	b, _ := os.ReadFile(g.path("updates.log"))
	for _, s := range []string{"TCP 1", "TLS 2", "заголовки 1", "этап неизвестен 1", "таймаутов 5", "api64.ipify.org"} {
		if !strings.Contains(string(b), s) {
			t.Fatalf("missing %s in %s", s, b)
		}
	}
}

func TestVPNRetryAddress(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("2001:db8::1")
	local := netip.MustParseAddr("127.0.0.1")
	masked := netip.MustParseAddr("::ffff:192.0.2.1")
	c := &candidate{raw: "hy2://secret@one.example:443", options: fields{"server": a.String()}}
	q := recheckQueue{{original: c}}
	retry := q.take()
	for _, ips := range [][]netip.Addr{{a, b}, {local, masked, b}, {b, a}} {
		if ip := probeAddress(ips, retry.previousAddr); ip != b {
			t.Fatal(ip)
		}
	}
	if probeAddress([]netip.Addr{local, masked}, a) != a || probeAddress([]netip.Addr{local}, a).IsValid() {
		t.Fatal("unsafe fallback")
	}
	if retry.options["server"] != "one.example" || retry.options["tls"].(fields)["server_name"] != "one.example" {
		t.Fatal("retry did not preserve DNS or SNI")
	}
}

func TestRealityEarlyEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"early close", io.EOF, 4},
		{"truncated handshake", io.ErrUnexpectedEOF, 4},
		{"refused", syscall.ECONNREFUSED, 1},
		{"timeout", context.DeadlineExceeded, 1},
		{"certificate", x509.UnknownAuthorityError{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			r := realityDialer{probeTestChannel{dial: func(ctx context.Context, n, a string) (net.Conn, error) {
				calls++
				return nil, tc.err
			}}}
			_, err := r.DialContext(context.Background(), "tcp", M.ParseSocksaddr("test.invalid:443"))
			if calls != tc.want || err != tc.err {
				t.Fatal(calls, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	r := realityDialer{probeTestChannel{dial: func(context.Context, string, string) (net.Conn, error) {
		calls++
		cancel()
		return nil, io.EOF
	}}}
	if _, err := r.DialContext(ctx, "tcp", M.Socksaddr{}); err != context.Canceled || calls != 1 {
		t.Fatal(calls, err)
	}
}

func TestTunnelIOStages(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	times := &requestTimes{start: time.Now()}
	c := &probeIOConn{Conn: a, times: times}
	go func() {
		var buf [4]byte
		if _, err := io.ReadFull(b, buf[:]); err == nil {
			b.Write(buf[:])
		}
		b.Close()
	}()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("test")); err != nil || times.firstWrite.Load() == 0 || times.firstRead.Load() != 0 {
		t.Fatal(err, times.describe())
	}
	var buf [4]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "test" || times.firstRead.Load() == 0 {
		t.Fatal(err, times.describe())
	}
	if strings.Contains(times.describe(), "test") {
		t.Fatal("leaked payload")
	}
}

func TestVPNTransportSelection(t *testing.T) {
	for _, test := range []struct {
		kind                                       string
		enabled, worker, reality, detour, fragment bool
	}{
		{"vless", false, false, false, false, false},
		{"vless", true, false, false, false, true},
		{"vless", true, true, false, true, false},
		{"vless", true, false, true, false, true},
		{"vless", true, true, true, true, false},
		{"hysteria2", true, false, false, false, false},
		{"tuic", true, true, false, false, false},
		{"shadowsocks", true, false, false, false, false},
	} {
		tls := fields{"enabled": true}
		if test.reality {
			tls["reality"] = fields{"enabled": true}
		}
		c := &candidate{result: result{Protocol: test.kind, Source: "starter", ServerFamily: "IPv4"}, options: fields{"tls": tls}}
		(ProfileOptions{AssistTLS: test.enabled, Igareck: test.worker}).configureTransport(c)
		if (c.options["detour"] == "igareck-tcp") != test.detour || (c.options["detour"] == "plastun-stream") != test.fragment {
			t.Fatalf("unexpected transport %+v", test)
		}
	}
}

package torunix

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

// Android's preview is a standalone libbox instance without a platform
// DNS transport. Let Android's libc resolve HTTPS names as in PlastunFetch.
// This path is for direct list downloads only, never a VPN probe or app data.
func systemFeedDial(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func feedDialFailure(err error) string {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		switch {
		case dns.IsNotFound:
			return "DNS · имя не найдено"
		case dns.Timeout():
			return "DNS · таймаут"
		default:
			return "DNS · ошибка разрешения имени"
		}
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Addr != nil {
		if _, port, e := net.SplitHostPort(op.Addr.String()); e == nil && port == "53" {
			return "DNS · " + failureClass(err)
		}
	}
	return "TCP · " + failureClass(err)
}

func (g *profiles) readList(ctx context.Context, link, name, platform string, system httpsDial) (string, string) {
	const maxBytes = 4 << 20
	viaBox := outboundDial(g.direct)
	if platform != "android" || !g.cfg.Preview {
		return readHTTPS(ctx, viaBox, link, maxBytes, true)
	}
	// Keep a common 12-second request deadline. A failed system lookup or
	// connect to a bundled public host may use the same resolver as the VPN
	// service. Never retry private subscription names through another DNS.
	public := slices.Contains(feeds, link)
	g.logUpdate(name + " · системный DNS Android")
	dial := func(dialCtx context.Context, network, address string) (net.Conn, error) {
		// net/http can detach its dial context from the request on cancellation.
		// This transport handles one request and never reuses connections.
		t, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(dialCtx, cancel)
		defer stop()
		first := t
		if public {
			var done context.CancelFunc
			first, done = context.WithTimeout(t, 5*time.Second)
			defer done()
		}
		start := time.Now()
		conn, err := system(first, network, address)
		if err == nil || !public || t.Err() != nil {
			return conn, err
		}
		g.logUpdate(fmt.Sprintf("%s · %s за %d мс · повтор через DNS профиля VPN", name, feedDialFailure(err), time.Since(start).Milliseconds()))
		return viaBox(t, network, address)
	}
	return readHTTPS(ctx, dial, link, maxBytes, true)
}

package torunix

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type rejectedFeedOutbound struct {
	adapter.Outbound
	attempts atomic.Int32
}

func (d *rejectedFeedOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	d.attempts.Add(1)
	return nil, &net.OpError{Op: "dial", Net: "udp", Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}, Err: syscall.ECONNREFUSED}
}

func TestVPNPreviewDNS(t *testing.T) {
	const personal = "https://private.example/secret?key=token"
	for _, tc := range []struct {
		label, platform, link string
		preview, connected    bool
		systemCalls, boxCalls int32
		reason                string
	}{
		{"android fallback", "android", feeds[0], true, false, 1, 1, "DNS · отказ в соединении"},
		{"subscription is private", "android", personal, true, false, 1, 0, "DNS · имя не найдено"},
		{"no retry after TCP success", "android", feeds[1], true, true, 1, 0, "TLS "},
		{"active VPN", "android", feeds[2], false, false, 0, 1, "DNS · отказ в соединении"},
		{"desktop", "windows", feeds[3], true, false, 0, 1, "DNS · отказ в соединении"},
		{"desktop", "linux", feeds[3], true, false, 0, 1, "DNS · отказ в соединении"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			outbound := &rejectedFeedOutbound{}
			g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Preview: tc.preview}, direct: outbound}
			var attempts atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			first := func(ctx context.Context, network, address string) (net.Conn, error) {
				attempts.Add(1)
				if network != "tcp" || !strings.HasSuffix(address, ":443") {
					t.Errorf("unexpected destination %s %s", network, address)
				}
				if tc.connected {
					a, b := net.Pipe()
					b.Close()
					return a, nil
				}
				return nil, &net.DNSError{Name: "private.example", Err: "secret", IsNotFound: true}
			}
			data, why := g.readList(ctx, tc.link, listName(tc.link, 0), tc.platform, first)
			if data != "" || !strings.HasPrefix(why, tc.reason) || attempts.Load() != tc.systemCalls || outbound.attempts.Load() != tc.boxCalls {
				t.Fatalf("system=%d direct=%d error=%s", attempts.Load(), outbound.attempts.Load(), why)
			}
			g.decodeList(listName(tc.link, 0), data, why, time.Millisecond)
			b, err := os.ReadFile(g.path("updates.log"))
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{"туннель", "secret", "private.example", "token", "127.0.0.1", "https://"} {
				if strings.Contains(string(b), word) {
					t.Errorf("unexpected %q in diagnostic %s", word, b)
				}
			}
		})
	}
}

func TestVPNPreviewIncrementalFeeds(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		g := &profiles{cfg: ProfileOptions{Mode: "auto", Dir: dir, Preview: true, Watch: true, Links: []string{"trojan://secret@local.invalid:443"}}}
		probe := func(_ context.Context, c *candidate) bool {
			c.Country, c.MS, c.Score = "DE", 90, 90
			return true
		}
		lists := make(chan listResult)
		go g.scan(ctx, probe, probe, lists, 0)
		check := func(loading bool, loaded, queued int) {
			t.Helper()
			// The preview paces workers by 100 ms between pairs of jobs.
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			var p struct {
				Preview, Loading                                          bool
				PublicLoaded, PublicQueued, Checked, Working, Total, Pass int
			}
			readData(g.path("progress.json"), &p)
			if !p.Preview || p.Loading != loading || p.PublicLoaded != loaded || p.PublicQueued != queued || p.Pass != 1 || p.Checked != queued+1 || p.Working != p.Checked || p.Total != p.Checked {
				t.Fatalf("bad preview progress %+v", p)
			}
			if _, err := os.Stat(g.path("route.json")); !os.IsNotExist(err) {
				t.Fatal("unexpected live route")
			}
		}
		check(true, 0, 0)
		lists <- listResult{idOf(feeds[0]), []string{"trojan://pw@one.invalid:443", "trojan://pw@one.invalid:443"}}
		check(true, 1, 1)
		lists <- listResult{idOf(feeds[1]), []string{"trojan://pw@one.invalid:443"}}
		check(true, 2, 1)
		lists <- listResult{idOf(feeds[2]), []string{"trojan://pw@two.invalid:443"}}
		check(true, 3, 2)
		close(lists)
		check(false, 3, 2)
	})
}

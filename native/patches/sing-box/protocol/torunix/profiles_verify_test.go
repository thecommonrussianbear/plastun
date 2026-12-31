package torunix

import (
	"context"
	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestVPNPhoneFailures(t *testing.T) {
	for _, tc := range []struct {
		mask          int
		reason        string
		ok, confirmed bool
	}{
		{1, "туннель EOF", false, false}, {2, "туннель EOF", false, false}, {0, "HTTPS таймаут", false, false}, {0, "туннель EOF", false, true}, {3, "", true, false}, {5, "", true, false},
	} {
		c := &candidate{}
		ok := (ProfileOptions{}).verifyVPN(context.Background(), c, func(_ context.Context, url string, _ int64) probeReply {
			if url == connectivityURL && tc.mask&1 != 0 {
				return probeReply{body: "success"}
			}
			if url == traceURL && tc.mask&2 != 0 {
				return probeReply{body: `{"ip":"8.8.8.8"}`}
			}
			if url == sampleURL && tc.mask&4 != 0 {
				return probeReply{body: strings.Repeat("a", 57609)}
			}
			return probeReply{reason: tc.reason}
		})
		if ok != tc.ok || c.confirmed != tc.confirmed || c.uncertain != (!tc.ok && !tc.confirmed) {
			t.Errorf("%+v got %v %v", tc, ok, c.problem)
		}
	}
}
func TestVPNFakeIPRestart(t *testing.T) {
	path := t.TempDir() + "/cache"
	a := netip.MustParseAddr("198.18.0.2")
	meta := &adapter.FakeIPMetadata{Inet4Range: netip.MustParsePrefix("198.18.0.0/15"), Inet6Range: netip.MustParsePrefix("fc00::/18"), Inet4Current: a, Inet6Current: netip.MustParseAddr("fc00::2")}
	for i := 0; i < 3; i++ {
		db, err := bbolt.Open(path, 0600, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &cachefile.CacheFile{DB: db}
		for _, ip := range []netip.Addr{a, meta.Inet6Current} {
			if i == 0 {
				if err := c.StoreFakeIPMapping(ip, "unit.test", meta); err != nil {
					t.Fatal(err)
				}
			} else {
				if got := c.FakeIPMetadata(); got == nil || got.Inet4Current != a || got.Inet6Current != meta.Inet6Current {
					t.Fatal(got)
				}
				if name, ok := c.FakeIPLoad(ip); !ok || name != "unit.test" {
					t.Fatal(name)
				}
			}
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
func TestCheckReportPrivacy(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
	c := &candidate{raw: "secret-password", result: result{ID: "secret-id", Source: "secret-source", IP: "192.0.2.10", Protocol: "vless"}}
	path := g.path("vpn-checks.log")
	if err := os.WriteFile(path, make([]byte, 128<<10), 0600); err != nil {
		t.Fatal(err)
	}
	g.logCheck(c, 1, 3, 8, time.Second, false, false)
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "vless") || strings.Contains(string(b), "secret") || strings.Contains(string(b), c.IP) {
		t.Fatal(err)
	}
}
func TestVPNUncertainRetention(t *testing.T) {
	for _, hard := range []bool{false, true} {
		link := "trojan://pw@host:10"
		g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Preview: true, Links: []string{link, "trojan://pw@host:20"}}}
		g.rank(context.Background(), func(_ context.Context, c *candidate) bool {
			if c.raw == link {
				c.confirmed = hard
				c.uncertain = !hard
				return false
			}
			c.MS = 100
			c.Country = "DE"
			return true
		})
		if g.removed[idOf(link)] != hard {
			t.Fatal(hard, g.removed)
		}
	}
}

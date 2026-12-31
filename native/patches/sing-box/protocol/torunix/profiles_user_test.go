package torunix

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"testing"
)

type userDialStub struct {
	adapter.Outbound
	calls int
	err   error
}

func (s *userDialStub) DialContext(ctx context.Context, n string, d M.Socksaddr) (net.Conn, error) {
	s.calls++
	return nil, s.err
}
func TestRetiredProtocolsNeverDial(t *testing.T) {
	for _, kind := range []string{"vmess", "trojan", "tuic", "socks", "http"} {
		s := &userDialStub{err: io.EOF}
		c := &candidate{result: result{Protocol: kind, Source: "cache"}, live: s}
		g := new(profiles)
		if g.probe(context.Background(), c) || s.calls != 0 {
			t.Fatalf("%s: %d dial attempts", kind, s.calls)
		}
	}
}

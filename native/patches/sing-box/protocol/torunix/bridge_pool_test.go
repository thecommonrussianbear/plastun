package torunix

import (
	"context"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type poolTestOutbound struct {
	adapter.Outbound
	connections atomic.Int32
}

func (o *poolTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	o.connections.Add(1)
	local, peer := net.Pipe()
	peer.Close()
	return local, nil
}

func TestBridgeTargetsUsesDistinctHTTPSOrigins(t *testing.T) {
	got := bridgeTargets([]string{
		"http://bridge.example", "https://user@bridge.example/private", "https://127.0.0.1/",
		"https://127.0.0.1./", "https://hidden.onion./", "https://BRIDGE.example/private", "https://bridge.example./", "https://bridge.example/other", "https://other.example:8443/p",
	})
	want := []string{"https://BRIDGE.example/", "https://other.example:8443/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBridgePoolRollsBackWithoutClosingOpenStreams(t *testing.T) {
	ctx := context.Background()
	pool := &bridgePool{}
	prior := &poolServer{outbound: &poolTestOutbound{}, scope: adapter.NewScope(ctx, nil)}
	candidate := &poolServer{outbound: &poolTestOutbound{}, scope: adapter.NewScope(ctx, nil)}
	var retired atomic.Int32
	candidate.scope.Add(func() error {
		retired.Add(1)
		return nil
	})
	pool.selectServer(prior)
	pool.startTrial(candidate)
	first, err := pool.DialContext(ctx, "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	pool.finishTrial(true)
	if retired.Load() != 0 {
		t.Fatal("rollback closed the candidate before its existing stream drained")
	}
	second, err := pool.DialContext(ctx, "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	if prior.outbound.(*poolTestOutbound).connections.Load() != 1 {
		t.Fatal("new connection did not return to the previous server")
	}
	first.Close()
	first.Close()
	if retired.Load() != 1 {
		t.Fatal("candidate did not retire exactly once after its stream closed")
	}
	pool.selectServer(nil)
}

func TestRouteIsolation(t *testing.T) {
	path := t.TempDir() + "/route"
	for _, test := range []struct{ raw, want string }{{"1", "1"}, {"2", "2"}, {"3", "0"}, {"1\n", "0"}, {"0", "0"}} {
		if err := os.WriteFile(path, []byte(test.raw), 0600); err != nil {
			t.Fatal(err)
		}
		user, password := routeCredentials(path)
		if user != "plastun-route-"+test.want || password != "update" {
			t.Fatal("incorrect route credentials")
		}
	}
}

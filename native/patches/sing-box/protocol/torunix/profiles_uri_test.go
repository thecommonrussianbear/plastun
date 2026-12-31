package torunix

import (
	"encoding/json"
	"net/url"
	"strconv"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestVLESSWebSocketShareLink(t *testing.T) {
	const prefix = "vless://id@192.0.2.1:443?security=tls&type=ws&host=cdn.example&path="
	for path, want := range map[string]string{
		"?ed=2048":                "/",
		"/ws?ed=2048&x=1":         "/ws?x=1",
		"/ws?x=1&ed=2048&y=2":     "/ws?x=1&y=2",
		"/ws?x=%2F+y&x=2&ed=2048": "/ws?x=%2F+y&x=2",
	} {
		raw := prefix + url.QueryEscape(path)
		kind, p := parseServer(raw)
		if p["tls"].(fields)["server_name"] != "192.0.2.1" || p["transport"].(fields)["path"] != path {
			t.Fatal("profile identity changed before activation")
		}
		c := &candidate{raw: raw, options: p, result: result{Protocol: kind}}
		c.configureWebSocket()
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var opts option.VLESSOutboundOptions
		if err := json.Unmarshal(b, &opts); err != nil {
			t.Fatal(err)
		}
		ws := opts.Transport.WebsocketOptions
		if ws.Path != want || ws.MaxEarlyData != 2048 || ws.EarlyDataHeaderName != "Sec-WebSocket-Protocol" ||
			ws.Headers.Build().Get("Host") != "cdn.example" || opts.Server != "192.0.2.1" ||
			opts.TLS.ServerName != "cdn.example" || !opts.TLS.Enabled || opts.TLS.Insecure {
			t.Fatalf("incorrect WS settings for %q: %s", path, b)
		}
	}
}

func TestVLESSWebSocketBoundaries(t *testing.T) {
	const prefix = "vless://id@origin.example:443?security=tls&type=ws&"
	for query, want := range map[string]string{
		"host=cdn.example&sni=explicit.example":     "explicit.example",
		"host=cdn.example&serverName=other.example": "other.example",
		"host=one.example&host=two.example":         "origin.example",
		"host=one.example,two.example":              "origin.example",
		"host=one.example%0D%0A":                    "origin.example",
		"host=one.example:443":                      "origin.example",
		"host=192.0.2.1":                            "origin.example",
		"host=bad_label.example":                    "origin.example",
		"host=":                                     "origin.example",
	} {
		raw := prefix + query
		kind, p := parseServer(raw)
		c := &candidate{raw: raw, options: p, result: result{Protocol: kind}}
		c.configureWebSocket()
		if got := p["tls"].(fields)["server_name"]; got != want {
			t.Errorf("SNI for %q: got %q, want %q", query, got, want)
		}
	}
	for _, path := range []string{"/ws?ed=2048bad", "/ws?ed=65536", "/ws?ed=1&ed=2", "/ws?othered=2048", "/ws?ed=-2"} {
		raw := prefix + "path=" + url.QueryEscape(path)
		kind, p := parseServer(raw)
		c := &candidate{raw: raw, options: p, result: result{Protocol: kind}}
		c.configureWebSocket()
		tr := p["transport"].(fields)
		if tr["max_early_data"] != nil || tr["path"] != path {
			t.Errorf("unexpected path rewrite %q: %v", path, tr)
		}
	}
	for _, raw := range []string{"hy2://pw@origin.example:443?type=ws", "vless://id@origin.example:443?security=tls&type=httpupgrade"} {
		raw += "&host=cdn.example&path=%2Fws%3Fed%3D2048"
		kind, p := parseServer(raw)
		c := &candidate{raw: raw, options: p, result: result{Protocol: kind}}
		before, _ := json.Marshal(p)
		c.configureWebSocket()
		after, _ := json.Marshal(p)
		if p == nil || string(before) != string(after) {
			t.Fatalf("unrelated profile changed: %s", after)
		}
	}
	empty := &candidate{result: result{Protocol: "vless"}}
	empty.configureWebSocket()
}

func TestDistinctPublicFiles(t *testing.T) {
	for i, link := range feeds {
		if checkSource(publicFeedSource(link)) != "список №"+strconv.Itoa(i+1) {
			t.Fatal("wrong source", i)
		}
	}
}

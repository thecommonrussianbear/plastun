package torunix

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/plastunstream"
)

func TestAssistedLocalHTTPS(t *testing.T) {
	payload := strings.Repeat("Plastun", 16384)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, payload) }))
	defer srv.Close()
	cert := srv.Certificate()
	for _, name := range []string{cert.DNSNames[0], "untrusted.invalid"} {
		opts := fields{"enabled": true, "server_name": name, "certificate": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}}
		c := &candidate{result: result{Protocol: "vless"}, options: fields{"tls": opts}}
		(ProfileOptions{AssistTLS: true}).configureTransport(c)
		b, _ := json.Marshal(opts)
		var tlsOpts option.OutboundTLSOptions
		if err := json.Unmarshal(b, &tlsOpts); err != nil || c.options["detour"] != "plastun-stream" || tlsOpts.Insecure {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cfg, err := boxTLS.NewClient(ctx, nil, name, tlsOpts)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		secure, err := boxTLS.ClientHandshake(ctx, plastunstream.WrapRecords(conn), cfg)
		if name == "untrusted.invalid" {
			if err == nil || !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("wrong hostname: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", "https://"+name+"/", nil)
		if err := req.Write(secure); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(secure), req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || string(body) != payload {
			t.Fatal("HTTPS content mismatch", err)
		}
	}
}

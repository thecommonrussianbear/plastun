package plastunstream

import (
	"bytes"
	"crypto/tls"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"testing"
	"time"
)

type recorder struct {
	net.Conn
	sent [][]byte
}

func (r *recorder) Write(b []byte) (int, error) {
	r.sent = append(r.sent, bytes.Clone(b))
	return len(b), nil
}
func (r *recorder) Read(b []byte) (int, error) { return 0, io.EOF }
func TestStream(t *testing.T) {
	seed := &recorder{}
	_ = tls.Client(seed, &tls.Config{ServerName: "a.example.com"}).Handshake()
	if len(seed.sent) == 0 {
		t.Fatal("no TLS record")
	}
	hello := seed.sent[0]
	pos := bytes.Index(hello, []byte("example.com")) + 3
	if middle(hello) != pos {
		t.Fatal("split position", middle(hello), pos)
	}
	for _, b := range [][]byte{hello, []byte("hello")} {
		r := &recorder{}
		c := Wrap(r)
		c.Write(nil)
		r.sent = nil
		if n, e := c.Write(b); n != len(b) || e != nil {
			t.Fatal(n, e)
		}
		if len(b) == len(hello) {
			if len(r.sent) != 3 || len(r.sent[0]) != 1 || len(r.sent[1]) != pos-1 {
				t.Fatal("wrong first record")
			}
		} else if len(r.sent) != 1 {
			t.Fatal("unexpected split")
		}
		if !bytes.Equal(bytes.Join(r.sent, nil), b) {
			t.Fatal("corrupted stream")
		}
		r.sent = nil
		c.Write(hello)
		if len(r.sent) != 1 {
			t.Fatal("repeat split")
		}
	}
}

func TestRecordBoundaries(t *testing.T) {
	seed := &recorder{}
	_ = tls.Client(seed, &tls.Config{ServerName: "a.example.com"}).Handshake()
	hello := seed.sent[0]
	pos := bytes.Index(hello, []byte("example.com")) + 3
	wire := append(bytes.Clone(hello), 23, 3, 3, 0, 1, 0)
	for _, cut := range []int{1, 4, 12, pos - 1, len(wire)} {
		r := &recorder{}
		c := Wrap(r)
		for _, part := range [][]byte{wire[:cut], wire[cut:]} {
			if len(part) == 0 {
				continue
			}
			if n, err := c.Write(part); n != len(part) || err != nil {
				t.Fatal(n, err)
			}
		}
		total := 0
		found := false
		for _, part := range r.sent {
			total += len(part)
			found = found || total == pos
		}
		if !found || len(r.sent[0]) != 1 || !bytes.Equal(bytes.Join(r.sent, nil), wire) {
			t.Fatal(cut)
		}
	}
}

func TestTLSRecords(t *testing.T) {
	seed := &recorder{}
	_ = tls.Client(seed, &tls.Config{ServerName: "a.example.com"}).Handshake()
	wire := append(bytes.Clone(seed.sent[0]), 23, 3, 3, 0, 1, 9)
	original := bytes.Clone(wire)
	r := &recorder{}
	n, err := WrapRecords(r).Write(wire)
	if n != len(wire) || err != nil || len(r.sent) != 2 || !bytes.Equal(wire, original) {
		t.Fatal(n, err)
	}
	if !bytes.Equal(append(bytes.Clone(r.sent[0][5:]), r.sent[1][5:]...), wire[5:]) {
		t.Fatal("payload changed")
	}
}
func TestFacebookHost(t *testing.T) {
	for host, want := range map[string]bool{"facebook.com": true, "WWW.facebook.com.": true, "a.fbcdn.net": true, "notfacebook.com": false, "facebook.com.example": false, "": false} {
		if facebookHost(host) != want {
			t.Fatal(host)
		}
	}
}

func TestStandaloneTCP(t *testing.T) {
	seed := &recorder{}
	_ = tls.Client(seed, &tls.Config{ServerName: "www.facebook.com"}).Handshake()
	wire := bytes.Clone(seed.sent[0])
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetReadDeadline(time.Now().Add(time.Second * 2))
	c := &firstRecord{Conn: conn, segment: true, records: true}
	if n, e := c.Write(wire); e != nil || n != len(wire) {
		t.Fatal(n, e)
	}
	var payload []byte
	for i := 0; i < 2; i++ {
		header := make([]byte, 5)
		if _, e := io.ReadFull(peer, header); e != nil || !bytes.Equal(header[:3], wire[:3]) {
			t.Fatal(e)
		}
		part := make([]byte, int(header[3])*256+int(header[4]))
		if _, e := io.ReadFull(peer, part); e != nil {
			t.Fatal(e)
		}
		payload = append(payload, part...)
	}
	if !bytes.Equal(payload, wire[5:]) {
		t.Fatal("changed handshake")
	}
}

func TestSelection(t *testing.T) {
	tr := new(transport)
	next := func() *firstRecord { c := new(firstRecord); tr.choices[0].apply(c, false); return c }
	a, b := next(), next()
	a.outcome(false)
	b.outcome(false)
	c := next()
	if c.segment || !c.records {
		t.Fatal("parallel failures advanced twice")
	}
	d := next()
	c.outcome(true)
	d.outcome(false)
	if next().segment {
		t.Fatal("stale failure displaced responding choice")
	}
	tr.InterfaceUpdated(nil)
	c.outcome(false)
	if got := next(); !got.segment || !got.records {
		t.Fatal("network reset")
	}
}

func TestIndependent(t *testing.T) {
	seed := &recorder{}
	_ = tls.Client(seed, &tls.Config{ServerName: "www.facebook.com"}).Handshake()
	b := append(bytes.Clone(seed.sent[0]), 23, 3, 3, 0, 1, 0)
	r := &recorder{}
	c := &firstRecord{Conn: r, records: true, independent: true}
	n, e := c.Write(b)
	if n != len(b) || e != nil || len(r.sent) != 2 {
		t.Fatal(n, e)
	}
	wire := bytes.Join(r.sent, nil)
	at := 5 + int(wire[3])*256 + int(wire[4])
	if len(r.sent[0]) <= at+5 || !bytes.Equal(append(bytes.Clone(wire[5:at]), wire[at+5:]...), b[5:]) {
		t.Fatal("record boundaries")
	}
}

func TestMobileFirst(t *testing.T) {
	var s selection
	a, b := new(firstRecord), new(firstRecord)
	s.apply(a, true)
	if !a.independent || a.segment || !a.records {
		t.Fatal("initial mobile choice")
	}
	a.outcome(false)
	s.apply(b, true)
	if b.independent || !b.segment || !b.records {
		t.Fatal("fallback")
	}
}

func TestVPNChoices(t *testing.T) {
	tr := new(transport)
	a := M.ParseSocksaddr("192.0.2.1:443")
	b := M.ParseSocksaddr("192.0.2.1:8443")
	prev := tr.vpnChoice(a, true)
	x := new(firstRecord)
	prev.apply(x, true)
	if !x.independent {
		t.Fatal("mobile choice")
	}
	x.outcome(false)
	if tr.vpnChoice(a, true) != prev || tr.vpnChoice(b, true) == prev || tr.vpnChoice(a, false) == prev {
		t.Fatal("endpoint isolation")
	}
	y := new(firstRecord)
	tr.vpnChoice(a, true).apply(y, true)
	if !y.segment || y.independent {
		t.Fatal("no rotation")
	}
	tr.InterfaceUpdated(nil)
	if tr.vpnChoice(a, true) == prev {
		t.Fatal("old network")
	}
}

func TestOpaqueStream(t *testing.T) {
	r := &recorder{}
	c := &firstRecord{Conn: r, opaque: true, records: true}
	data := bytes.Repeat([]byte{22, 3, 1, 0, 2, 1, 3}, 100)
	for range 2 {
		if n, err := c.Write(data); err != nil || n != len(data) {
			t.Fatal(n, err)
		}
	}
	if len(r.sent) != 3 || len(r.sent[0]) != 1 || !bytes.Equal(bytes.Join(r.sent, nil), bytes.Repeat(data, 2)) {
		t.Fatal("opaque bytes changed")
	}
}

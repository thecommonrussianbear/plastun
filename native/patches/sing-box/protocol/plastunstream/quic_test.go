package plastunstream

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestQUICFlow(t *testing.T) {
	b := make([]byte, 1200)
	b[0] = 0xc1
	b[4] = 1
	b[5] = 8
	b[16] = 0x44
	b[17] = 0x9e
	if !initialPacket(b) {
		t.Fatal("v1")
	}
	b[0] = 0xd0
	binary.BigEndian.PutUint32(b[1:], 0x6b3343cf)
	if !initialPacket(b) {
		t.Fatal("v2")
	}
	for _, bad := range [][]byte{b[:1199], make([]byte, 1200), append(bytes.Clone(b[:15]), bytes.Repeat([]byte{255}, 1185)...)} {
		r := new(recorder)
		c := &quicSocket{Conn: r, state: new(selection)}
		c.Write(bad)
		if len(r.sent) != 1 || !bytes.Equal(bad, r.sent[0]) {
			t.Fatal("invalid")
		}
	}
	s := new(selection)
	for _, count := range []int{1, 5, 20, 0, 1} {
		r := new(recorder)
		c := &quicSocket{Conn: r, state: s, token: s.generation.Load()}
		c.Write(b)
		c.Write(b)
		if len(r.sent) != count+2 || !bytes.Equal(r.sent[count], b) || !bytes.Equal(r.sent[count+1], b) {
			t.Fatal(count)
		}
		for _, probe := range r.sent[:count] {
			if !bytes.Equal(probe, quicProbe[:]) {
				t.Fatal("probe")
			}
		}
		c.finish(false)
		c.finish(false)
	}
}

func TestDiscovery(t *testing.T) {
	stun := make([]byte, 20)
	stun[1] = 1
	binary.BigEndian.PutUint32(stun[4:], 0x2112a442)
	discord := make([]byte, 74)
	discord[1] = 1
	discord[3] = 70
	for _, b := range [][]byte{stun, discord} {
		for i, n := range []int{2, 6, 12, 2, 6, 2, 6, 0, 0} {
			r := new(recorder)
			c := &quicSocket{Conn: r, state: new(selection), token: uint64(i), standalone: true}
			c.Write(b)
			c.Write(b)
			if len(r.sent) != n+2 || !bytes.Equal(r.sent[n], b) || !bytes.Equal(r.sent[n+1], b) {
				t.Fatal(i, n)
			}
		}
		r := new(recorder)
		c := &quicSocket{Conn: r, state: new(selection)}
		c.Write(b)
		if len(r.sent) != 1 {
			t.Fatal("unexpected VPN discovery")
		}
	}
	discord[8] = 1
	stun[3] = 4
	if discordRequest(discord) || stunBinding(stun) {
		t.Fatal("malformed")
	}
}

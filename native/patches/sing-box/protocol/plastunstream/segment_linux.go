package plastunstream

// Socket technique adapted from hufrea/byedpi desync.c (306b65d).
// See accompanying MIT license.
import (
	"fmt"
	"github.com/sagernet/sing/common/control"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
	"io"
	"net"
)

func init() {
	firstSegment = shortFirst
	snapshot = func(conn net.Conn) string {
		tcp, ok := N.UnwrapReader(conn).(*net.TCPConn)
		if !ok {
			return "no TCP info"
		}
		var msg string
		err := control.Conn(tcp, func(fd uintptr) error {
			info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if e != nil {
				return e
			}
			msg = fmt.Sprintf("tcp acked=%d pending=%d retry=%d mss=%d rtt=%d", info.Bytes_acked, info.Unacked, info.Total_retrans, info.Snd_mss, info.Rtt/1000)
			return nil
		})
		if err != nil {
			return "no TCP info"
		}
		return msg
	}
}
func shortFirst(conn net.Conn, b []byte) (int, error, bool) {
	tcp, ok := N.UnwrapReader(conn).(*net.TCPConn)
	if !ok || len(b) < 2 {
		return 0, nil, false
	}
	addr, ok := tcp.RemoteAddr().(*net.TCPAddr)
	if !ok || addr.IP.To4() == nil {
		return 0, nil, false
	}
	started := false
	n := 0
	err := control.Conn(tcp, func(fd uintptr) error {
		old, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
		if e != nil || old <= 1 {
			return nil
		}
		set := func(ttl int) error { return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl) }
		if set(1) != nil {
			return nil
		}
		started = true
		n, e = unix.SendmsgN(int(fd), b[:1], nil, nil, unix.MSG_NOSIGNAL)
		if restore := set(old); restore != nil {
			return restore
		}
		return e
	})
	if !started {
		return 0, nil, false
	}
	if err != nil {
		return max(n, 0), err, true
	}
	if n != 1 {
		return 0, io.ErrShortWrite, true
	}
	m, e := conn.Write(b[1:])
	return m + 1, e, true
}

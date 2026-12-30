package torunix

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const traceURL = "https://api64.ipify.org?format=json"
const backupTraceURL = "https://ident.me/json"
const connectivityURL = "https://detectportal.firefox.com/success.txt"
const sampleURL = "https://raw.githubusercontent.com/thecommonrussianbear/plastun/150d00c2a9be9ce6ac9f6d456b1bd3b8dd4f7f98/docs/screenshots/android.png"
const sampleMirror = "https://cdn.jsdelivr.net/gh/thecommonrussianbear/plastun@150d00c2a9be9ce6ac9f6d456b1bd3b8dd4f7f98/docs/screenshots/android.png"

func validCode(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' && code != "XX" && code != "ZZ"
}

// Tor stores sorted inclusive ranges, decimal IPv4 and literal IPv6.
// Seek within a single open snapshot. Avoid loading the database per worker.
func (cfg ProfileOptions) lookupCountry(ip string) string {
	addr, e := netip.ParseAddr(ip)
	if e != nil {
		return ""
	}
	addr = addr.Unmap()
	path := cfg.GeoIP
	if addr.Is6() {
		path = cfg.GeoIP6
	}
	if path == "" {
		return ""
	}
	f, e := os.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		return ""
	}
	parse := func(s string) netip.Addr {
		if addr.Is6() {
			a, _ := netip.ParseAddr(s)
			return a
		}
		n, e := strconv.ParseUint(s, 10, 32)
		if e != nil {
			return netip.Addr{}
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		return netip.AddrFrom4(b)
	}
	lo, hi := int64(0), st.Size()
	rd := bufio.NewReaderSize(f, 512)
	for lo < hi {
		mid := lo + (hi-lo)/2
		start := mid
		if mid > lo {
			start--
		}
		if _, e = f.Seek(start, io.SeekStart); e != nil {
			return ""
		}
		rd.Reset(f)
		if mid > lo {
			part, err := rd.ReadSlice('\n')
			if err != nil {
				hi = mid
				continue
			}
			start += int64(len(part))
		}
		if start >= hi {
			hi = mid
			continue
		}
		line, err := rd.ReadSlice('\n')
		if err != nil && err != io.EOF {
			return ""
		}
		if len(line) == 0 {
			return ""
		}
		next := start + int64(len(line))
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") {
			lo = next
			continue
		}
		v := strings.Split(s, ",")
		if len(v) != 3 {
			return ""
		}
		a, b := parse(v[0]), parse(v[1])
		if a.BitLen() != addr.BitLen() || b.BitLen() != addr.BitLen() || b.Less(a) {
			return ""
		}
		if addr.Less(a) {
			hi = mid
			continue
		}
		if b.Less(addr) {
			lo = next
			continue
		}
		if validCode(v[2]) {
			return v[2]
		}
		return ""
	}
	return ""
}

func traceResult(body string) (string, string) {
	var ip, loc string
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		var obj struct {
			IP, CC  string
			Country string `json:"country_code"`
		}
		if json.Unmarshal([]byte(body), &obj) != nil {
			return "", ""
		}
		ip, loc = obj.IP, obj.CC
		if loc == "" {
			loc = obj.Country
		}
	} else {
		for _, line := range strings.Split(body, "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch k {
			case "ip":
				ip = v
			case "loc":
				loc = v
			}
		}
	}
	a, e := netip.ParseAddr(ip)
	if e != nil || a.Zone() != "" || !safeIP(a) {
		return "", ""
	}
	loc = strings.ToUpper(loc)
	if loc != "" && !validCode(loc) {
		return "", ""
	}
	return a.Unmap().String(), loc
}

type fetchProbe func(context.Context, string) string

func routeTrace(ctx context.Context, fetch fetchProbe) (string, string, int64) {
	return (ProfileOptions{}).verifyRoute(ctx, fetch)
}

// A public IP from a validated HTTPS response proves connectivity even
// without a country. A separate HTTPS canary covers a total IP-service outage.
func (cfg ProfileOptions) verifyRoute(ctx context.Context, fetch fetchProbe) (string, string, int64) {
	var seen string
	var latency int64
	for _, target := range []string{traceURL, backupTraceURL, connectivityURL} {
		if ctx.Err() != nil {
			return "", "", 0
		}
		if target == connectivityURL && seen != "" {
			break
		}
		at := time.Now()
		t, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		body := fetch(t, target)
		failed := t.Err() != nil
		cancel()
		if failed {
			continue
		}
		ms := max(time.Since(at).Milliseconds(), int64(1))
		if target == connectivityURL {
			if strings.TrimSpace(body) == "success" {
				return "", "", ms
			}
			break
		}
		ip, code := traceResult(body)
		if ip == "" {
			continue
		}
		if code == "" {
			code = cfg.lookupCountry(ip)
		}
		if code != "" {
			return ip, code, ms
		}
		if seen == "" {
			seen, latency = ip, ms
		}
	}
	if ctx.Err() != nil {
		return "", "", 0
	}
	return seen, "", latency
}

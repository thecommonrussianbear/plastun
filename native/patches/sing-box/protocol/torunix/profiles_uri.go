package torunix

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	M "github.com/sagernet/sing/common/metadata"
)

type fields = map[string]any

func idOf(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func decode64(s string) string {
	for _, c := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, e := c.DecodeString(strings.TrimRight(strings.TrimSpace(s), "=")); e == nil {
			return string(b)
		}
	}
	return ""
}
func canonical(raw string) string { s, _, _ := strings.Cut(raw, "#"); return strings.TrimSpace(s) }

// Apply share-link conventions only at dial time. Changing the fields used
// for the profile ID would invalidate existing pins, blocks and private IDs.
func (c *candidate) configureVLESSWebSocket() {
	tr, _ := c.options["transport"].(fields)
	if c.Protocol != "vless" || tr["type"] != "ws" {
		return
	}
	tls, _ := c.options["tls"].(fields)
	if u, err := url.Parse(c.raw); err == nil && tls != nil {
		q := u.Query()
		host := q.Get("host")
		if q.Get("sni") == "" && q.Get("serverName") == "" && len(q["host"]) == 1 &&
			strings.Contains(strings.TrimSuffix(host, "."), ".") && !strings.Contains(host, "_") && M.IsDomainName(host) {
			tls["server_name"] = strings.TrimSuffix(host, ".")
		}
	}

	// ed is a decimal early-data limit inside the decoded WS path. Avoid
	// unescaping, normalising or reordering the other query parameters.
	path, _ := tr["path"].(string)
	base, query, ok := strings.Cut(path, "?")
	if !ok || tr["max_early_data"] != nil {
		return
	}
	params := strings.Split(query, "&")
	index, size := -1, 0
	for i, param := range params {
		value, found := strings.CutPrefix(param, "ed=")
		if !found {
			continue
		}
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil || len(value) > 5 || index != -1 {
			return
		}
		index, size = i, int(n)
	}
	if index == -1 {
		return
	}
	if base == "" {
		base = "/"
	}
	params = append(params[:index], params[index+1:]...)
	if len(params) > 0 {
		base += "?" + strings.Join(params, "&")
	}
	tr["path"] = base
	tr["max_early_data"] = size
	tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
}

func parseServer(raw string) (string, fields) {
	raw = canonical(raw)
	vm := strings.HasPrefix(raw, "vmess://")
	if vm {
		var v fields
		if json.Unmarshal([]byte(decode64(raw[8:])), &v) != nil {
			return "", nil
		}
		get := func(k string) string {
			if v[k] == nil {
				return ""
			}
			return fmt.Sprint(v[k])
		}
		if get("tls") != "tls" || get("aid") != "" && get("aid") != "0" {
			return "", nil
		}
		q := url.Values{"security": {"tls"}, "sni": {get("sni")}, "type": {get("net")}, "path": {get("path")}, "host": {get("host")}}
		if get("net") == "grpc" {
			q.Set("serviceName", strings.TrimPrefix(get("path"), "/"))
		}
		raw = "vmess://" + url.User(get("id")).String() + "@" + net.JoinHostPort(get("add"), get("port")) + "?" + q.Encode()
	}
	if strings.HasPrefix(raw, "ss://") && !strings.Contains(raw, "@") {
		raw = "ss://" + decode64(raw[5:])
	}
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" {
		return "", nil
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 {
		return "", nil
	}
	p := fields{"server": u.Hostname(), "server_port": port}
	user := u.User.Username()
	pass, _ := u.User.Password()
	q := u.Query()
	kind := u.Scheme
	sec := q.Get("security")
	if q.Get("plugin") != "" || q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" {
		return "", nil
	}
	switch kind {
	case "vless", "vmess":
		if user == "" || sec != "tls" && sec != "reality" {
			return "", nil
		}
		p["uuid"] = user
		if vm {
			p["security"] = "auto"
		} else if f := q.Get("flow"); f != "" {
			p["flow"] = f
		}
	case "trojan", "hy2", "hysteria2":
		if user == "" {
			return "", nil
		}
		if kind == "hy2" {
			kind = "hysteria2"
		}
		if kind == "hysteria2" {
			if pass != "" {
				user += ":" + pass
			}
			if o := q.Get("obfs"); o != "" {
				if o != "salamander" || q.Get("obfs-password") == "" {
					return "", nil
				}
				p["obfs"] = fields{"type": o, "password": q.Get("obfs-password")}
			}
		}
		p["password"] = user
		sec = "tls"
	case "tuic":
		if user == "" || pass == "" {
			return "", nil
		}
		p["uuid"] = user
		p["password"] = pass
		sec = "tls"
		switch cc := q.Get("congestion_control"); cc {
		case "":
		case "bbr", "cubic", "new_reno":
			p["congestion_control"] = cc
		default:
			return "", nil
		}
		switch r := q.Get("udp_relay_mode"); r {
		case "":
		case "native", "quic":
			p["udp_relay_mode"] = r
		default:
			return "", nil
		}
	case "socks", "socks5", "http", "https":
		sec = ""
		if kind == "https" {
			kind = "http"
			sec = "tls"
		}
		if strings.HasPrefix(kind, "socks") {
			kind = "socks"
			p["version"] = "5"
		}
		p["username"] = user
		p["password"] = pass
	case "ss":
		if pass == "" {
			user, pass, _ = strings.Cut(decode64(user), ":")
		}
		if pass == "" {
			return "", nil
		}
		switch user {
		case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		default:
			return "", nil
		}
		kind = "shadowsocks"
		p["method"] = user
		p["password"] = pass
		sec = ""
	default:
		return "", nil
	}
	if sec != "" {
		name := q.Get("sni")
		if name == "" {
			name = q.Get("serverName")
		}
		if name == "" {
			name = u.Hostname()
		}
		tls := fields{"enabled": true, "server_name": name}
		if sec == "reality" {
			if q.Get("pbk") == "" {
				return "", nil
			}
			tls["reality"] = fields{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
		}
		if sec == "reality" || q.Get("fp") != "" && kind == "vless" {
			fp := q.Get("fp")
			if fp == "" {
				fp = "chrome"
			}
			tls["utls"] = fields{"enabled": true, "fingerprint": fp}
		}
		if a := q.Get("alpn"); a != "" {
			tls["alpn"] = strings.Split(a, ",")
		}
		p["tls"] = tls
	}
	if kind == "vless" || kind == "vmess" || kind == "trojan" {
		switch q.Get("type") {
		case "", "tcp", "raw":
		case "httpupgrade":
			p["transport"] = fields{"type": "httpupgrade", "host": q.Get("host"), "path": q.Get("path")}
		case "h2", "http":
			tr := fields{"type": "http", "path": q.Get("path")}
			if host := q.Get("host"); host != "" {
				var names []string
				for _, name := range strings.Split(host, ",") {
					if v := strings.TrimSpace(name); v != "" {
						names = append(names, v)
					}
				}
				if len(names) > 0 {
					tr["host"] = names
				}
			}
			p["transport"] = tr
		case "ws":
			tr := fields{"type": "ws", "path": q.Get("path")}
			if h := q.Get("host"); h != "" {
				tr["headers"] = fields{"Host": h}
			}
			p["transport"] = tr
		case "grpc":
			p["transport"] = fields{"type": "grpc", "service_name": q.Get("serviceName")}
		default:
			return "", nil
		}
	}
	return kind, p
}

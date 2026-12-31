package torunix

import (
	"context"
	"fmt"
	"strings"
	"time"
)

var legacyVPNLog string

func (c *candidate) check(ctx context.Context, target string, limit int64) (string, string) {
	start := time.Now()
	body, why := getDiagnostic(ctx, c.live, target, limit)
	label, status := "HTTPS", why
	switch target {
	case connectivityURL:
		label = "Firefox"
		if status == "" && strings.TrimSpace(body) != "success" {
			status = "неверный ответ"
		}
	case traceURL, backupTraceURL:
		label = "ipify"
		if target == backupTraceURL {
			label = "ident"
		}
		if status == "" {
			ip, cc := traceResult(body)
			if ip == "" {
				status = "нет IP"
			} else if cc == "" {
				status = "IP без страны"
			}
		}
	case sampleURL, sampleMirror:
		label = "скорость"
		if target == sampleMirror {
			label = "зеркало"
		}
		if status == "" && int64(len(body)) != limit {
			status = "неполный ответ"
		}
	}
	if status == "" {
		status = "OK"
	}
	c.details += fmt.Sprintf(" | %s=%s/%dмс", label, status, time.Since(start).Milliseconds())
	return body, why
}
func (g *profiles) logCheck(c *candidate, pass, checked, total int, elapsed time.Duration, ok, paused bool) {
	if g.cfg.Dir == "" || c.Protocol == "tor" || g.cfg.Preview {
		return
	}
	protocol := c.Protocol
	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "socks", "http":
	default:
		protocol = "другое"
	}
	state := "отказ"
	if paused {
		state = "Перепроверка · пауза после обрыва"
	} else if c.uncertain {
		state = "Перепроверка · " + c.problem
	} else if ok {
		state = "работает"
		if c.Country == "" {
			state += " без страны"
		}
	} else if c.details == "" {
		state += " при подготовке"
	}
	if c.recheck {
		state = "повтор · " + state
	}
	line := fmt.Sprintf("%s #%d %d/%d %s %s %dмс%s\n", time.Now().Format(time.RFC3339), pass, checked, total, protocol, state, elapsed.Milliseconds(), c.details)
	name := "vpn-checks.log"
	if legacyVPNLog == "1" {
		name = "switches.log"
	}
	g.appendLog(name, line)
}

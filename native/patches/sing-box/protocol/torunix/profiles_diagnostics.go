package torunix

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

var legacyVPNLog string

func serviceResult(target, body, why string, limit int64) string {
	if why != "" {
		switch why {
		case "сервис проверки HTTP 401":
			return "HTTP 401 · сервис требует авторизацию"
		case "сервис проверки HTTP 403":
			return "HTTP 403 · сервис отклонил запрос"
		case "сервис проверки HTTP 429":
			return "HTTP 429 · превышен лимит запросов сервиса"
		case "сервис проверки HTTP 502":
			return "HTTP 502 · ошибка шлюза"
		case "сервис проверки HTTP 503":
			return "HTTP 503 · сервис временно недоступен"
		case "сервис проверки HTTP 504":
			return "HTTP 504 · шлюз не дождался ответа"
		case "ответ превышает лимит":
			return fmt.Sprintf("чтение ответа · лимит %d Б превышен", limit)
		}
		if strings.HasPrefix(why, "сервис проверки HTTP 3") {
			return why + " · ожидался HTTP 200, перенаправления отключены"
		}
		stage, reason, _ := strings.Cut(why, " ")
		switch stage {
		case "TCP", "DNS":
			stage += " сервера"
		case "туннель":
			stage = "установка туннеля"
		case "TLS":
			stage = "TLS к сервису"
		case "запрос":
			stage = "отправка GET"
		case "заголовки":
			stage = "ожидание заголовков HTTP"
		case "чтение":
			stage = "чтение ответа"
		default:
			return why
		}
		if reason == "EOF" {
			reason = "EOF · соединение закрыто без объяснения"
		}
		return stage + " · " + reason
	}
	if i := probeIndex(target); i >= 0 {
		s := probeServices[i]
		switch s.kind {
		case textCheck:
			if !s.validContent(body) {
				return "проверка текста · ожидалось " + strings.ReplaceAll(s.expected, "\n", " ") + ", получен другой ответ"
			}
			if target == connectivityURL {
				return "текст success · OK"
			}
			return "контрольный текст · OK"
		case locationCheck:
			ip, cc := s.location(body)
			if ip == "" {
				return "проверка ответа · нет допустимого публичного IP"
			}
			if cc == "" {
				return "IP получен · страна не указана"
			}
			return "IP получен · страна " + cc
		case speedOnly, sampleCheck:
			if int64(len(body)) != limit {
				return fmt.Sprintf("проверка размера · %d из %d Б", len(body), limit)
			}
			if !s.validContent(body) {
				return "контрольная сумма не совпала"
			}
			return fmt.Sprintf("размер %d Б · OK", limit)
		}
	}
	return "OK"
}

func (c *candidate) check(ctx context.Context, target string, limit int64) (string, string) {
	var req requestTimes
	var budget string
	if end, ok := ctx.Deadline(); ok {
		budget = fmt.Sprintf(" · доступно %d мс", max(0, time.Until(end).Round(time.Millisecond).Milliseconds()))
	}
	body, why := req.read(ctx, outboundDial(c.live), target, limit, false)
	status := serviceResult(target, body, why, limit)
	c.details += fmt.Sprintf(" | %s%s · %s%s · всего %d мс", probeLabel(target)+" · старт "+req.start.Format("15:04:05.000"), budget, req.describe(), status, time.Since(req.start).Milliseconds())
	return body, why
}

// Endpoint is always the LAST field so that the copy action can drop it
// without parsing any hostnames. Never log a raw URI, path, SNI or credential.
func (c *candidate) endpoint() string {
	if c.parent != nil {
		c = c.parent
	}
	server, _ := c.options["server"].(string)
	port, _ := c.options["server_port"].(int)
	host := c.originalHost
	if host == "" {
		host = server
	}
	if port < 1 || port > 65535 {
		return ""
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return ""
		}
		host = a.String()
	} else if !M.IsDomainName(host) {
		return ""
	}
	value := net.JoinHostPort(host, strconv.Itoa(port))
	if a, err := netip.ParseAddr(server); err == nil && a.Zone() == "" && a.String() != host {
		value += " → " + a.String()
	}
	return " | сервер=" + value
}

func checkSource(source string) string {
	switch source {
	case "starter":
		return "комплект"
	case "personal":
		return "личный"
	case "subscription":
		return "подписка"
	case "cache":
		return "сохранённый"
	case "import":
		return "импорт"
	}
	for i, link := range feeds {
		if source != "" && (strings.Contains(link, "/"+source+"/") || source == "Nyrokume" && strings.HasPrefix(link, "https://nyrokume.github.io/")) {
			return fmt.Sprintf("список №%d", i+1)
		}
	}
	return "список"
}

func (c *candidate) transportLabel() string {
	if c.parent != nil {
		c = c.parent
	}
	name := "tcp"
	if c.Protocol == "hysteria2" || c.Protocol == "tuic" {
		name = "quic"
	}
	tr, _ := c.options["transport"].(fields)
	switch tr["type"] {
	case "ws", "httpupgrade", "http", "grpc":
		name = tr["type"].(string)
	}
	if opts, _ := c.options["tls"].(fields); opts != nil {
		if opts["reality"] != nil {
			name += "/Reality"
		} else {
			name += "/TLS"
		}
	}
	return name
}

func (c *candidate) logID() string {
	return idOf("journal:" + c.ID)[:10]
}

func (g *profiles) logCheck(c *candidate, pass, checked, total int, elapsed time.Duration, ok, paused bool) {
	if g.cfg.Dir == "" || c.Protocol == "tor" {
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
	} else if c.uncertain && !ok {
		state = "Перепроверка · " + c.problem
		if c.recheck {
			state += " · повтор завершён без подтверждения"
		}
	} else if ok {
		state = "работает"
		if validCode(c.Country) {
			state += " · " + c.Country
		} else {
			state += " без страны"
		}
		if c.MS > 0 {
			state += fmt.Sprintf(" · %d мс", c.MS)
		}
		if !g.cfg.Preview && !g.eligible(c) {
			if g.cfg.Country != "" && !strings.EqualFold(c.Country, g.cfg.Country) {
				state += " · не совпадает с выбранной страной"
			} else {
				state += " · ограничение выбора"
			}
		}
	} else if c.problem != "" {
		state += " · " + c.problem
	} else if c.details == "" {
		state += " при подготовке"
	}
	attempt := "первая проверка"
	if c.recheck {
		attempt = "повтор"
	}
	mode := "VPN"
	if g.cfg.Preview {
		mode = "до подключения"
	}
	position := fmt.Sprintf("обход %d · %d/%d", pass, checked, total)
	if total == 0 {
		position = "активный маршрут"
		attempt = "контроль"
	}
	name := "vpn-checks.log"
	endpoint := c.endpoint()
	if legacyVPNLog == "1" {
		name = "switches.log"
		endpoint = ""
	}
	// The same opaque alias links a first attempt to its retry even after
	// a profile is discarded or the list order changes.
	alias := c.logID()
	started := c.probeStarted
	if started.IsZero() {
		started = time.Now().Add(-elapsed)
	}
	extra := " | начало проверки " + started.Format(time.RFC3339Nano)
	if c.ServerFamily != "" {
		extra += " | до сервера " + c.ServerFamily
	}
	if c.previousAddr.IsValid() {
		extra += " · ранее " + family(c.previousAddr)
	}
	if ok {
		if a, e := netip.ParseAddr(c.IP); e == nil {
			extra += " | выход " + family(a)
		}
	}
	if !ok && c.uncertain {
		extra += " | причина недоступности не установлена"
	}
	if c.Limited {
		extra += " | ограниченное соединение · проверка передачи данных"
	}
	if ok && c.SpeedKbps == 0 {
		extra += " | результат замера скорости отсутствует"
	}
	if ok && total > 0 && !paused && !g.cfg.Preview && g.eligible(c) && g.active != nil && g.active.ID != c.ID && c.Protocol != "tor" && g.active.Protocol != "tor" {
		current := g.active
		extra += fmt.Sprintf(" | сравнение с ID %s · текущий %d мс · кандидат %d мс", current.logID(), current.MS, c.MS)
		if g.cfg.Strategy != "latency" && g.cfg.Strategy != "eco" {
			if current.SpeedKbps > 0 && c.SpeedKbps > 0 {
				extra += fmt.Sprintf(" · текущий %d кбит/с · кандидат %d кбит/с", current.SpeedKbps, c.SpeedKbps)
			} else {
				extra += " · недостаточно замеров скорости"
			}
		} else {
			extra += fmt.Sprintf(" · оценка %d → %d", current.Score, c.Score)
		}
		if current.Limited && !g.useful(current) && (current.SpeedKbps == 0 || c.SpeedKbps == 0) {
			extra += fmt.Sprintf(" · ограниченное соединение · стабильность %d → %d · смена %t", current.Stability, c.Stability, g.shouldSwitch(c, current))
		} else if g.shouldSwitch(c, current) {
			extra += " · проходит порог 10%"
		} else {
			extra += " · нет подтверждённого преимущества от 10%"
		}
	}
	if total == 0 && ok && g.eligible(c) {
		extra += " | контроль пройден · маршрут доступен"
	}
	if paused {
		extra += " | пауза до " + g.cooldown[c.ID].Format("15:04:05.000")
	}
	g.appendLog(name, fmt.Sprintf("%s %s · %s · ID %s · %s · %s/%s · %s · %s · %d мс%s%s",
		time.Now().Format(time.RFC3339Nano), mode, position, alias, checkSource(c.Source), protocol, c.transportLabel(), attempt, state, elapsed.Milliseconds(), extra+c.details, endpoint))
}

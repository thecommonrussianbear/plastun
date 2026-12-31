package torunix

import (
	"context"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
)

// Only the class of the underlying interface is persisted. Never SSID, SIM,
// carrier, MAC address, gateway or the name of the user's interface.
const (
	wifiLink   = "wifi"
	mobileLink = "cellular"
	wiredLink  = "ethernet"
)

func linkLabel(k string) string {
	switch k {
	case wifiLink:
		return "Wi-Fi"
	case mobileLink:
		return "мобильная сеть"
	case wiredLink:
		return "Ethernet"
	}
	return "тип сети неизвестен"
}

var desktopLink = func(name string, index int) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if name == "" {
		// Proxy mode may not have a sing-box default-interface monitor.
		routes, _ := os.ReadFile("/proc/net/route")
		best := -1
		for _, line := range strings.Split(string(routes), "\n") {
			f := strings.Fields(line)
			if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
				continue
			}
			metric, e := strconv.Atoi(f[6])
			if e == nil && (best < 0 || metric < best) {
				name, best = f[0], metric
			}
		}
	}
	if name == "" || strings.Contains(name, "/") {
		return ""
	}
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "wl") || strings.HasPrefix(n, "wifi") {
		return wifiLink
	}
	if strings.HasPrefix(n, "ww") || strings.HasPrefix(n, "rmnet") || strings.HasPrefix(n, "ccmni") {
		return mobileLink
	}
	if _, err := os.Stat("/sys/class/net/" + name + "/wireless"); err == nil {
		return wifiLink
	}
	if strings.HasPrefix(n, "en") || strings.HasPrefix(n, "eth") {
		return wiredLink
	}
	return ""
}

func (g *profiles) currentLink() string {
	if g.detectLink != nil {
		return g.detectLink()
	}
	if g.ctx == nil {
		return ""
	}
	nm := service.FromContext[adapter.NetworkManager](g.ctx)
	if nm != nil && nm.InterfaceMonitor() != nil {
		if i := nm.InterfaceMonitor().DefaultInterface(); i != nil {
			if runtime.GOOS == "android" {
				for _, n := range nm.NetworkInterfaces() {
					if n.Index != i.Index {
						continue
					}
					switch n.Type {
					case C.InterfaceTypeWIFI:
						return wifiLink
					case C.InterfaceTypeCellular:
						return mobileLink
					case C.InterfaceTypeEthernet:
						return wiredLink
					}
				}
				if strings.HasPrefix(i.Name, "wlan") {
					return wifiLink
				}
				if strings.HasPrefix(i.Name, "rmnet") {
					return mobileLink
				}
				return ""
			}
			return desktopLink(i.Name, i.Index)
		}
	}
	return desktopLink("", 0)
}

func (g *profiles) InterfaceUpdated(context.Context) {
	select {
	case g.linkChanged <- struct{}{}:
	default:
	}
}

func (g *profiles) rankFile(name string) string {
	if g.link == "" {
		return g.path(name)
	}
	return g.path(g.link + "-" + name)
}

func (g *profiles) otherScores() map[string]bool {
	keep := map[string]bool{}
	for _, key := range []string{wifiLink, mobileLink, wiredLink} {
		if key == g.link {
			continue
		}
		var scores map[string]int64
		readData(g.path(key+"-scores.json"), &scores)
		for id, ms := range scores {
			if ms > 0 {
				keep[id] = true
			}
		}
	}
	return keep
}

// Stop the old generation, including queued retries, before applying any
// scores to the new one. The VPN interface and the list cache stay alive.
func (g *profiles) networkRanking(ctx context.Context, measure, trace func(context.Context, *candidate) bool) {
	g.link = g.currentLink()
	for ctx.Err() == nil {
		child, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		old := g.link
		target := old
		go func() {
			defer close(done)
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-child.Done():
					return
				case <-g.linkChanged:
				case <-ticker.C:
				}
				if next := g.currentLink(); next != "" && next != old {
					target = next
					cancel()
					return
				}
			}
		}()
		g.logUpdate("VPN · загрузка рейтинга · " + linkLabel(old))
		g.scan(child, measure, trace, nil, 0)
		switched := child.Err() != nil
		cancel()
		<-done
		if ctx.Err() != nil || !switched {
			return
		}
		g.link = target
		g.logUpdate("VPN · смена сети · " + linkLabel(old) + " → " + linkLabel(g.link) + " · требуется новая проверка HTTPS")
		g.probes.mu.Lock()
		g.probes.state = [serviceCount]serviceHealth{}
		g.probes.mu.Unlock()
	}
}

// Return only an ordering hint. The fresh verification and country gates
// remain mandatory, and slow historical winners cannot block a backup.
func (g *profiles) preferredOrder(rows []result) map[string]int64 {
	order := map[string]int64{}
	if g.link == "" {
		return order
	}
	rank := append([]result(nil), rows...)
	sort.SliceStable(rank, func(i, j int) bool {
		a, b := rank[i], rank[j]
		if g.cfg.Strategy != "latency" && g.cfg.Strategy != "eco" && a.SpeedKbps != b.SpeedKbps {
			return a.SpeedKbps > b.SpeedKbps
		}
		return a.MS < b.MS
	})
	for _, r := range rank {
		if r.Protocol == "tor" || !g.eligible(&candidate{result: r}) || g.excluded[r.ID] || r.MS <= 0 {
			continue
		}
		order[r.ID] = int64(len(order)) + 1
	}
	return order
}

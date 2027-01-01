package torunix

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

func TestVPNUpdateJournal(t *testing.T) {
	const url = "https://hidden.example/list?token=secret"
	const raw = "hy2://pw@192.0.2.1:443"
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Links: []string{"sub+" + url}}, cache: map[string][]string{}, secret: map[string]bool{}}
	key := idOf(url)
	name := g.listNameByKey(key)
	data := strings.Join([]string{raw, raw + "#label", "http://username:password@hidden.example:88", "bad line"}, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(data))
	lines := g.decodeList(name, encoded, "", 123*time.Millisecond)
	if len(lines) != 2 {
		t.Fatal("valid subscription rejected")
	}
	g.applyList(listResult{key, lines})
	got := g.load(context.Background(), false, key)
	if len(got) != 1 || !got[0].private {
		t.Fatal("subscription merge")
	}
	g.applyList(listResult{key, lines})
	g.applyList(listResult{key, lines[:1]})
	if g.decodeList(name, "", "сервис проверки HTTP 503", 19*time.Millisecond) != nil ||
		g.decodeList(name, "invalid://secret", "", time.Millisecond) != nil ||
		g.decodeList(name, "", "", time.Millisecond) != nil {
		t.Fatal("invalid subscription accepted")
	}
	if len(g.cache[key]) != 1 {
		t.Fatal("old list overwritten")
	}
	var causes probeIssues
	causes.note(&candidate{problem: "secret raw exception"}, false)
	g.logIssues(1, causes)
	log, err := os.ReadFile(g.path("updates.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Личная подписка №1", "HTTP 200", "123 мс", "Base64 · строк 4", "разобрано 2 из 2", "пропущено 0", "не подходят по типу 0", "дубликатов 1", "протоколы · hysteria2 1", "без изменений", "список изменился", "19 мс · HTTP 503", "список не заменён", "нет подходящих записей", "пустой ответ", "другая ошибка"} {
		if !strings.Contains(string(log), want) {
			t.Fatalf("missing %q in %s", want, log)
		}
	}
	for _, private := range []string{"hidden.example", "secret", "192.0.2.1", "pw@", "password", "label", "token=", encoded, key} {
		if strings.Contains(string(log), private) {
			t.Fatal("leaked private data")
		}
	}
}

func TestSupportedVPNOnly(t *testing.T) {
	rejected := []string{"ss://aes-256-gcm:pw@host:443", "trojan://pw@host:443", "vmess://invalid", "tuic://id:pw@host:443", "socks5://host:1080", "https://host:443", "http://host:80"}
	valid := []string{"vless://id@host:443?security=tls", "hy2://pw@host:443"}
	for _, mode := range []string{"auto", "manual", "mixed", "shadowsocks", "ss", "vmess", "trojan", "tuic", "http", "socks", "proxy"} {
		g := &profiles{cfg: ProfileOptions{Mode: mode, Dir: t.TempDir(), Links: append(rejected, valid...)}, secret: map[string]bool{}, cache: map[string][]string{idOf(feeds[0]): rejected}}
		for _, c := range g.load(context.Background(), false) {
			if !supportedVPN(c.Protocol) {
				t.Fatalf("%s queued %s", mode, c.Protocol)
			}
		}
		for _, kind := range []string{"shadowsocks", "trojan", "vmess", "tuic", "http", "socks"} {
			c := &candidate{result: result{Protocol: kind}, live: recoveryEndpoint{}}
			if g.allowed(kind) || g.eligible(c) || g.activate(context.Background(), c) {
				t.Fatal(mode, kind)
			}
		}
		if g.decodeList("test", strings.Join(rejected, "\n"), "", 0) != nil {
			t.Fatal("unsupported feed")
		}
		if n := len(g.decodeList("test", strings.Join(append(rejected, valid...), "\n"), "", 0)); n != len(valid) {
			t.Fatal(n)
		}
	}
}

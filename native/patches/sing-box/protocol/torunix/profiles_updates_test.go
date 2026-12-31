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
	const raw = "trojan://pw@192.0.2.1:443"
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir(), Mode: "auto", Strategy: "private", Links: []string{"sub+" + url}}, cache: map[string][]string{}, secret: map[string]bool{}}
	key := idOf(url)
	name := g.listNameByKey(key)
	data := strings.Join([]string{raw, raw + "#label", "http://username:password@hidden.example:88", "bad line"}, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(data))
	lines := g.decodeList(name, encoded, "", 123*time.Millisecond)
	if len(lines) != 4 {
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
	for _, want := range []string{"Личная подписка №1", "HTTP 200", "123 мс", "Base64 · строк 4", "разобрано 3 из 4", "пропущено 1", "не подходят по типу 1", "дубликатов 1", "протоколы · trojan 1", "без изменений", "список изменился", "19 мс · HTTP 503", "список не заменён", "нет подходящих записей", "пустой ответ", "другая ошибка"} {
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

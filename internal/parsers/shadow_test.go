package parsers

import (
	"fmt"
	"strings"
	"testing"
)

const shadowSample = "root:$y$j9T$FAKESALT$FAKEHASHVALUE:20000:0:99999:7:::\n" +
	"dan:!$6$FAKESALT$FAKEHASHVALUE:20400:1:90:7:3:20800:\n" +
	"daemon:*:19000:0:99999:7:::\n" +
	"guest::0:0:99999:7:::\n" +
	"# a comment\n" +
	"old:ab01FAKEHASH1:19500::::::\n"

func TestShadowDatesNeverHashes(t *testing.T) {
	r := run(t, write(t, "renamed.txt", []byte(shadowSample)), nil)
	if r.err != nil || len(r.warns) != 0 {
		t.Fatalf("err %v warns %v", r.err, r.warns)
	}
	var facts []string
	for _, f := range r.factList {
		if f[0] == "linux.shadow" {
			facts = append(facts, f[1])
		}
	}
	want := []string{
		"root: password set: a yescrypt password; last changed 2024-10-04, minimum days between changes 0, warning days 7",
		"dan: password locked; holds a SHA-512 password; last changed 2025-11-08, minimum days between changes 1, maximum days 90, warning days 7, days usable after expiry 3; account expires 2026-12-13",
		"daemon: password no password: password logins disabled; last changed 2022-01-08, minimum days between changes 0, warning days 7",
		"guest: password no password: a login that asks for one accepts an empty password; must be changed at the next login, minimum days between changes 0, warning days 7",
		"old: password set: a DES password (crypt's oldest scheme); last changed 2023-05-23",
	}
	if strings.Join(facts, "\n") != strings.Join(want, "\n") {
		t.Errorf("facts:\n%s", strings.Join(facts, "\n"))
	}
	if len(r.events) != 4 || r.events[1].Type != "password-changed" || utc(r.events[1]) != "2025-11-08T00:00:00Z" || r.events[1].User != "dan" {
		t.Errorf("events %+v", r.events)
	}
	all := r.text + strings.Join(r.notes, " ")
	for _, e := range r.events {
		all += e.Message + fmt.Sprint(e.Fields)
	}
	for _, f := range r.factList {
		all += f[1]
	}
	if strings.Contains(all, "FAKE") {
		t.Errorf("a hash reached the output:\n%s", all)
	}
	if !strings.Contains(r.text, "root:$y$(removed):20000") || !strings.Contains(r.text, "dan:!$6$(removed):") || !strings.Contains(r.text, "old:(removed-DES):19500") {
		t.Errorf("text:\n%s", r.text)
	}
}

func TestShadowRedact(t *testing.T) {
	red, ok := ShadowRedact([]byte(shadowSample + "broken:FAKEHASH:x\n"))
	if !ok || strings.Contains(string(red), "FAKE") || !strings.Contains(string(red), "broken:(removed)\n") {
		t.Errorf("%v\n%s", ok, red)
	}
	// Redacting twice changes nothing, and the redacted copy is read the same.
	if again, _ := ShadowRedact(red); string(again) != string(red) {
		t.Errorf("not stable:\n%s", again)
	}
	if r := run(t, write(t, "s", red), nil); len(r.events) != 4 || !strings.Contains(r.facts["linux.shadow"], "DES") {
		t.Errorf("redacted copy: %d events, %v", len(r.events), r.facts)
	}
	for _, s := range []string{"root:x:0:0:root:/root:/bin/bash\ndan:x:1000:1000::/home/dan:/bin/bash\n", "a:b:c\n", "one:$6$x$y:20000:0:99999:7:::\n"} {
		if _, ok := ShadowRedact([]byte(s)); ok {
			t.Errorf("%q taken for shadow", s)
		}
	}
}

func TestLinuxDetails(t *testing.T) {
	doc := LinuxDetailsHeader + "\nvolume: /p5\nhostname: web01\ntimezone: Europe/London\nos: Debian GNU/Linux 13 (trixie)\nunknown: x\n"
	r := run(t, write(t, "d", []byte(doc)), nil)
	if r.err != nil || r.facts["linux.hostname"] != "web01" || r.facts["linux.os"] != "Debian GNU/Linux 13 (trixie)" || len(r.factList) != 3 {
		t.Errorf("err %v facts %v", r.err, r.factList)
	}
}

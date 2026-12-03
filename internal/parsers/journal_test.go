package parsers

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

// TestJournalAgainstJournalctl reads every testdata/linux/journal-*.journal
// that has journalctl's JSON of the same file beside it (journalctl --file
// X -o json) and requires the same entries, times and field values. The
// files are real (the owner's) or written by systemd-journal-remote from
// them in each format; testdata is not committed.
func TestJournalAgainstJournalctl(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "linux", "journal-*.journal"))
	if len(files) == 0 {
		t.Skip("no journal samples in testdata/linux")
	}
	for _, p := range files {
		ref := strings.TrimSuffix(p, ".journal") + ".json"
		if _, err := os.Stat(ref); err != nil {
			continue
		}
		t.Run(filepath.Base(p), func(t *testing.T) {
			if k := kindOf(mustRead(t, p)); k != detect.Journal {
				t.Fatalf("identified as %q", k)
			}
			r := run(t, p, nil)
			if r.err != nil || len(r.warns) > 0 {
				t.Fatalf("err %v warns %v", r.err, r.warns)
			}
			f, _ := os.Open(ref)
			defer f.Close()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 1<<20), 64<<20)
			i, checked := 0, 0
			meant := map[string]int{}
			for sc.Scan() {
				var want map[string]any
				if err := json.Unmarshal(sc.Bytes(), &want); err != nil {
					t.Fatal(err)
				}
				if i >= len(r.events) {
					t.Fatalf("journalctl has more than our %d entries", len(r.events))
				}
				e := r.events[i]
				i++
				// Messages whose meaning is read must have been given it.
				ident, _ := want["SYSLOG_IDENTIFIER"].(string)
				wmsg, _ := want["MESSAGE"].(string)
				switch {
				case strings.HasPrefix(ident, "sshd") && strings.HasPrefix(wmsg, "Accepted "):
					if e.Type != "ssh-logon" || e.Fields["remote_address"] == nil {
						t.Errorf("entry %d: %q read as %s", i+1, wmsg, e.Type)
					}
					meant["ssh-logon"]++
				case ident == "sudo" && strings.Contains(wmsg, "COMMAND="):
					if !strings.HasPrefix(e.Type, "sudo-") {
						t.Errorf("entry %d: %q read as %s", i+1, wmsg, e.Type)
					}
					meant[e.Type]++
				}
				us, _ := strconv.ParseInt(want["__REALTIME_TIMESTAMP"].(string), 10, 64)
				if e.Stamp.UTC.UnixMicro() != us {
					t.Fatalf("entry %d: time %d, journalctl %d", i, e.Stamp.UTC.UnixMicro(), us)
				}
				for k, v := range want {
					if strings.HasPrefix(k, "__") {
						continue
					}
					switch v := v.(type) {
					case string:
						if len(v) <= maxJournalValue && e.Fields[k] != v {
							t.Fatalf("entry %d %s: %q, journalctl %q", i, k, e.Fields[k], v)
						}
						checked++
					case []any: // repeated field, or binary as numbers
						if _, isNum := v[0].(float64); isNum {
							if !strings.Contains(fmt.Sprint(e.Fields[k]), "binary data") && !strings.Contains(fmt.Sprint(e.Fields[k]), "[") {
								t.Errorf("entry %d %s: binary kept as %q", i, k, e.Fields[k])
							}
							continue
						}
						var vs []string
						for _, x := range v {
							vs = append(vs, fmt.Sprint(x))
						}
						if fmt.Sprint(e.Fields[k]) != fmt.Sprint(vs) {
							t.Fatalf("entry %d %s: %v, journalctl %v", i, k, e.Fields[k], vs)
						}
						checked++
					}
				}
			}
			if i != len(r.events) {
				t.Fatalf("%d events, journalctl %d entries", len(r.events), i)
			}
			types := map[string]int{}
			for _, e := range r.events {
				if e.Type != "logged" {
					types[e.Type]++
				}
			}
			t.Logf("%d entries and %d field values agree with journalctl; checked meanings %v; all meanings %v", i, checked, meant, types)
		})
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// buildJournal writes a minimal journal: a header, then for each entry its
// data objects and the entry. Hash tables and entry arrays are left out:
// the reader walks the objects. comp is 0, or journal object flag 1 (xz),
// 2 (lz4) or 4 (zstd), applied to every data object.
func buildJournal(t *testing.T, compact bool, comp uint8, entries [][]string, realtimes []uint64) []byte {
	t.Helper()
	le := binary.LittleEndian
	out := make([]byte, 272)
	copy(out, "LPKSHHRH")
	incompat := uint32(0)
	if compact {
		incompat |= 16
	}
	switch comp {
	case 1:
		incompat |= 1
	case 2:
		incompat |= 2
	case 4:
		incompat |= 8
	}
	le.PutUint32(out[12:], incompat)
	out[16] = 0 // OFFLINE
	copy(out[40:], bytes.Repeat([]byte{0xAB}, 16))
	le.PutUint64(out[88:], 272)
	obj := func(typ, flags uint8, body []byte) uint64 {
		for len(out)%8 != 0 {
			out = append(out, 0)
		}
		off := uint64(len(out))
		h := make([]byte, 16)
		h[0], h[1] = typ, flags
		le.PutUint64(h[8:], uint64(16+len(body)))
		out = append(out, h...)
		out = append(out, body...)
		return off
	}
	var tail uint64
	for i, fields := range entries {
		var offs []uint64
		for _, f := range fields {
			payload := []byte(f)
			switch comp {
			case 1:
				var b bytes.Buffer
				w, _ := xz.NewWriter(&b)
				w.Write(payload)
				w.Close()
				payload = b.Bytes()
			case 2:
				buf := make([]byte, lz4.CompressBlockBound(len(payload)))
				n, err := lz4.CompressBlock([]byte(f), buf, nil)
				if err != nil || n == 0 {
					t.Fatalf("lz4: %v", err)
				}
				payload = append(binary.LittleEndian.AppendUint64(nil, uint64(len(f))), buf[:n]...)
			case 4:
				enc, _ := zstd.NewWriter(nil)
				payload = enc.EncodeAll(payload, nil)
				enc.Close()
			}
			pre := 48 // hash, next hash, next field, entry, entry array, n entries
			if compact {
				pre += 8
			}
			offs = append(offs, obj(1, comp, append(make([]byte, pre), payload...)))
		}
		body := make([]byte, 48)
		le.PutUint64(body[0:], uint64(i+1))
		le.PutUint64(body[8:], realtimes[i])
		le.PutUint64(body[16:], 5_000_000+uint64(i))
		copy(body[24:40], bytes.Repeat([]byte{0xB0}, 16))
		for _, o := range offs {
			if compact {
				body = binary.LittleEndian.AppendUint32(body, uint32(o))
			} else {
				body = binary.LittleEndian.AppendUint64(body, o)
				body = binary.LittleEndian.AppendUint64(body, 0)
			}
		}
		tail = obj(3, 0, body)
	}
	le.PutUint64(out[96:], uint64(len(out))-272)
	le.PutUint64(out[136:], tail)
	le.PutUint64(out[152:], uint64(len(entries)))
	return out
}

var journalSample = [][]string{
	{"_HOSTNAME=web1", "SYSLOG_IDENTIFIER=sshd", "_PID=812", "_SYSTEMD_UNIT=ssh.service", "MESSAGE=Accepted publickey for dan from 203.0.113.7 port 50122 ssh2"},
	{"_HOSTNAME=web1", "SYSLOG_IDENTIFIER=sudo", "MESSAGE=" + strings.Repeat("dan : TTY=pts/0 ; PWD=/home/dan ; USER=root ; COMMAND=/usr/bin/id ", 20), "TAG=a", "TAG=b"},
	{"_HOSTNAME=web1", "_COMM=kernel", "MESSAGE=binary\x00inside"},
}

func TestJournal(t *testing.T) {
	times := []uint64{1763630100123456, 1763630160000000, 1763630220000000}
	for _, compact := range []bool{false, true} {
		for _, comp := range []uint8{0, 1, 2, 4} {
			name := fmt.Sprintf("compact=%v compression=%d", compact, comp)
			data := buildJournal(t, compact, comp, journalSample, times)
			if k := kindOf(data); k != detect.Journal {
				t.Fatalf("%s: identified as %q", name, k)
			}
			r := run(t, write(t, "renamed.bin", data), nil)
			if r.err != nil || len(r.warns) > 0 || len(r.events) != 3 {
				t.Fatalf("%s: err %v warns %v, %d events", name, r.err, r.warns, len(r.events))
			}
			e0, e1, e2 := r.events[0], r.events[1], r.events[2]
			if utc(e0) != "2025-11-20T09:15:00.123456Z" || e0.Source != "journal" || e0.Type != "ssh-logon" || e0.Category != CatAccount || e0.User != "dan" ||
				e0.Fields["remote_address"] != "203.0.113.7" || e0.Fields["auth_method"] != "publickey" ||
				e0.Message != "sshd[812]: Accepted publickey for dan from 203.0.113.7 port 50122 ssh2" ||
				e0.Fields["_SYSTEMD_UNIT"] != "ssh.service" || e0.Fields["seqnum"] != uint64(1) || e0.Fields["boot_id"] != strings.Repeat("b0", 16) {
				t.Errorf("%s: %+v", name, e0)
			}
			if !strings.HasPrefix(e1.Message, "sudo: dan : TTY=pts/0") || fmt.Sprint(e1.Fields["TAG"]) != "[a b]" ||
				e1.Type != "sudo-command" || e1.Category != CatExecution || e1.Fields["run_as"] != "root" {
				t.Errorf("%s: %+v", name, e1)
			}
			if e2.Message != "kernel: [13 bytes of binary data]" || e2.Type != "logged" || e2.Category != CatLog {
				t.Errorf("%s: %q", name, e2.Message)
			}
			if r.facts["journal.machine_id"] != strings.Repeat("ab", 16) || r.facts["journal.hostname"] != "web1" || r.facts["journal.state"] != "OFFLINE" {
				t.Errorf("%s: facts %v", name, r.facts)
			}
		}
	}
}

// A journal copied while being written: zeros where journald had not
// written yet are the end, said in a note; an entry cut off is the end, said
// in a warning; nothing hangs or panics on damage.
func TestJournalDamaged(t *testing.T) {
	times := []uint64{1763630100123456, 1763630160000000, 1763630220000000}
	data := buildJournal(t, true, 4, journalSample, times)
	online := append([]byte(nil), data...)
	online[16] = 1
	online = append(online, make([]byte, 4096)...)
	r := run(t, write(t, "online", online), nil)
	if r.err != nil || len(r.warns) > 0 || len(r.events) != 3 || !strings.Contains(strings.Join(r.notes, "|"), "ONLINE") {
		t.Errorf("online: err %v warns %v, %d events, notes %v", r.err, r.warns, len(r.events), r.notes)
	}
	cut := data[:len(data)-10]
	r = run(t, write(t, "cut", cut), nil)
	if len(r.events) != 2 || len(r.warns) != 1 || !strings.Contains(r.warns[0], "could not be read past") {
		t.Errorf("cut: %d events, warns %v", len(r.events), r.warns)
	}
	for n := 0; n <= len(data); n += 41 {
		_ = run(t, write(t, "t", data[:n]), nil)
	}
	for i := 0; i < len(data); i += 7 {
		d := append([]byte(nil), data...)
		d[i] ^= 0x5A
		_ = run(t, write(t, "c", d), nil)
	}
}

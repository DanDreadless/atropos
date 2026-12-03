// Command mkbig writes a large made-up log for measuring how Atropos copes
// with size: JSON lines (the default) or syslog, one event a line, spread
// over thirty days with a few hosts, programs and users, so the chips and
// histogram have something to count. The output is the same for the same
// arguments.
//
//	go run ./scripts/mkbig -n 10000000 -o big.jsonl
//	go run ./scripts/mkbig -n 1000000 -format syslog -o messages
package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"time"
)

func main() {
	n := flag.Int("n", 1000000, "events to write")
	format := flag.String("format", "jsonl", "jsonl or syslog")
	out := flag.String("o", "", "output file")
	flag.Parse()
	if *out == "" || (*format != "jsonl" && *format != "syslog") {
		flag.Usage()
		os.Exit(2)
	}
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	r := rand.New(rand.NewSource(1))
	hosts := []string{"ws-001", "ws-002", "ws-003", "srv-file", "srv-web", "dc-01"}
	programs := []string{"sshd", "cron", "kernel", "nginx", "sudo", "systemd", "postfix"}
	users := []string{"alice", "bob", "carol", "svc-backup", "root"}
	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	step := 30 * 24 * time.Hour / time.Duration(*n)
	for i := 0; i < *n; i++ {
		t := start.Add(time.Duration(i)*step + time.Duration(r.Intn(1000))*time.Microsecond)
		host, prog, user := hosts[r.Intn(len(hosts))], programs[r.Intn(len(programs))], users[r.Intn(len(users))]
		msg := fmt.Sprintf("session %d for %s from 10.0.%d.%d port %d", i, user, r.Intn(256), r.Intn(256), 1024+r.Intn(60000))
		if *format == "jsonl" {
			fmt.Fprintf(w, `{"timestamp":"%s","hostname":"%s","program":"%s","user":"%s","message":"%s"}`+"\n",
				t.Format("2006-01-02T15:04:05.000000Z"), host, prog, user, msg)
		} else {
			fmt.Fprintf(w, "%s %s %s[%d]: %s\n", t.Format("Jan _2 15:04:05"), host, prog, 100+r.Intn(30000), msg)
		}
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Command mkdemo writes the demo case's evidence: made-up artefacts from the
// three computers of a made-up company (see internal/demo for the story and
// demo/README.md for what each view shows).
//
//	go run ./scripts/mkdemo -out demo/evidence
//
// The output is the same on every run and every machine; demo/evidence in
// the repository is what it writes.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/DanDreadless/atropos/internal/demo"
)

func main() {
	out := flag.String("out", "", "folder to write the hosts' evidence into (made if missing; must be empty)")
	flag.Parse()
	if *out == "" {
		log.Fatal("usage: go run ./scripts/mkdemo -out DIR")
	}
	if entries, err := os.ReadDir(*out); err == nil && len(entries) > 0 {
		log.Fatalf("%s is not empty; give an empty or new folder", *out)
	}
	if err := demo.Write(*out); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote the evidence of WS-ICARUS, SRV-DELPHI, DC-OLYMPUS and the USB stick to %s\n", *out)
}

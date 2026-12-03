//go:build unix

package ingest

import "golang.org/x/sys/unix"

// limitMemory caps this process's address space at limit bytes, so a parser
// that balloons on hostile input fails its one file instead of exhausting
// the machine. The address space counts a little more than the memory in
// use (thread stacks, mapped code), which the generous default allows for.
func limitMemory(limit int64) error {
	return unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: uint64(limit), Max: uint64(limit)})
}

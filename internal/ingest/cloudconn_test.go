package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/analysis"
)

// Sign-ins in a cloud audit trail are connections to the service, from the
// address each came from: a host of the case when the address is stated
// for it, the bare address otherwise. A failed sign-in is not one. The
// service is a node of its own, whatever the trail was added under; the
// same in-process and in the isolated worker.
func TestCloudSignInsAreConnections(t *testing.T) {
	ual := strings.Join([]string{
		`{"CreationTime":"2026-11-02T09:00:00","Id":"1","Operation":"UserLoggedIn","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":15,"ResultStatus":"Success","UserId":"dan@contoso.com","Workload":"AzureActiveDirectory","ClientIP":"203.0.113.10"}`,
		`{"CreationTime":"2026-11-02T09:01:00","Id":"2","Operation":"UserLoggedIn","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":15,"ResultStatus":"Success","UserId":"dan@contoso.com","Workload":"AzureActiveDirectory","ClientIP":"203.0.113.10"}`,
		`{"CreationTime":"2026-11-02T10:00:00","Id":"3","Operation":"UserLoggedIn","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":15,"ResultStatus":"Success","UserId":"dan@contoso.com","Workload":"AzureActiveDirectory","ClientIP":"198.51.100.66:4433"}`,
		`{"CreationTime":"2026-11-02T10:05:00","Id":"4","Operation":"UserLoginFailed","OrganizationId":"8d4121ed-0008-406d-bff9-0d5bb312183c","RecordType":15,"ResultStatus":"Failed","UserId":"eve@contoso.com","Workload":"AzureActiveDirectory","ClientIP":"192.0.2.99"}`,
	}, "\n") + "\n"
	trail := `{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","accountId":"111111111111","userName":"dan"},"eventTime":"2026-11-02T11:00:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","sourceIPAddress":"203.0.113.10","responseElements":{"ConsoleLogin":"Success"},"recipientAccountId":"111111111111"}]}`
	counts := map[string]int{}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			if _, err := c.s.AddHost("WS-A"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.s.SetDetails("WS-A", map[string]string{"ip_addresses": "203.0.113.10"}); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			var paths []string
			for name, b := range map[string]string{"audit.jsonl": ual, "trail.json": trail} {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, p)
			}
			c.ingest(t, paths...)
			rep, err := analysis.Connections(c.s)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, cn := range rep.Connections {
				got = append(got, cn.Kind+" "+cn.From+" -> "+cn.To+" "+cn.Account+" "+time.Unix(0, cn.Start).UTC().Format("15:04")+" "+cn.SeenOn)
			}
			sort.Strings(got)
			want := []string{
				"cloud host:WS-A -> cloud:AWS (account 111111111111) dan 11:00 target",
				"cloud host:WS-A -> cloud:Microsoft 365 (tenant 8d4121ed-0008-406d-bff9-0d5bb312183c) dan@contoso.com 09:00 target",
				"cloud ip:198.51.100.66 -> cloud:Microsoft 365 (tenant 8d4121ed-0008-406d-bff9-0d5bb312183c) dan@contoso.com 10:00 target",
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("connections\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			for _, cn := range rep.Connections {
				if strings.HasPrefix(cn.To, "cloud:Microsoft") && cn.From == "host:WS-A" && (cn.Target == nil || len(cn.Target.Events) != 2) {
					t.Errorf("the two sign-ins a minute apart should be one connection: %+v", cn.Target)
				}
				if cn.From == "ip:198.51.100.66" && !strings.Contains(strings.Join(cn.Reasons, " | "), "state a host's public addresses") {
					t.Errorf("%v", cn.Reasons)
				}
			}
			for _, n := range rep.Nodes {
				if strings.HasPrefix(n.ID, "cloud:") && n.Kind != "cloud" {
					t.Errorf("%+v", n)
				}
			}
			counts[mode] = int(c.count(t, "SELECT COUNT(*) FROM events WHERE ts_type IN ('sign-in', 'sign-in-failed')"))
			c.verifyOK(t)
		})
	}
	if counts["in-process"] != 5 || counts["isolated"] != 5 {
		t.Errorf("sign-in events: %v", counts)
	}
}

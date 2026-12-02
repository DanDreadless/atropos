package demo

import (
	"time"

	"github.com/DanDreadless/atropos/internal/artw"
)

// srumDB is WS-ICARUS's System Resource Usage Monitor database. Windows
// writes a record for each program about once an hour, covering the hour
// before; the times are WS-ICARUS's clock (three minutes fast), on the hour
// as it showed it, which at() gives here. It shows:
//
//	09:00  Chrome's downloads; procdump64.exe's first run
//	11:00  PowerShell fetching upd.exe; upd.exe starting to send
//	12:00  procdump64.exe writing the 6 MiB dump; upd.exe sending most
//	13:00  upd.exe still sending
//
// SRUM does not record where the data went.
func srumDB() []byte {
	const (
		idIcarus = iota + 1
		idSystem
		idChrome
		idExplorer
		idProcdump
		idPowerShell
		idUpd
	)
	app := func(p string) []byte { return wideZ(`\Device\HarddiskVolume3\` + p) }
	ids := artw.ESETable{Name: "SruDbIdMapTable", Columns: []artw.ESEColumn{
		{Name: "IdType", Type: artw.ESEByte}, {Name: "IdIndex", Type: artw.ESELong}, {Name: "IdBlob", Type: artw.ESELongBinary}},
		Rows: [][]any{
			{3, idIcarus, sid(5, 21, 1004336348, 1177238915, 682003330, icarusRID)},
			{3, idSystem, sid(5, 18)},
			{0, idChrome, app(`Program Files\Google\Chrome\Application\chrome.exe`)},
			{0, idExplorer, app(`Windows\explorer.exe`)},
			{0, idProcdump, app(`Users\icarus\Downloads\procdump64.exe`)},
			{0, idPowerShell, app(`Windows\System32\WindowsPowerShell\v1.0\powershell.exe`)},
			{0, idUpd, app(`Users\icarus\AppData\Local\Temp\upd.exe`)},
		}}

	usageCols := []artw.ESEColumn{{Name: "AutoIncId", Type: artw.ESELong}, {Name: "TimeStamp", Type: artw.ESEDateTime},
		{Name: "AppId", Type: artw.ESELong}, {Name: "UserId", Type: artw.ESELong}}
	for _, c := range []string{"ForegroundCycleTime", "BackgroundCycleTime", "FaceTime"} {
		usageCols = append(usageCols, artw.ESEColumn{Name: c, Type: artw.ESELongLong})
	}
	for _, c := range []string{"ForegroundContextSwitches", "BackgroundContextSwitches"} {
		usageCols = append(usageCols, artw.ESEColumn{Name: c, Type: artw.ESELong})
	}
	for _, side := range []string{"Foreground", "Background"} {
		usageCols = append(usageCols, artw.ESEColumn{Name: side + "BytesRead", Type: artw.ESELongLong},
			artw.ESEColumn{Name: side + "BytesWritten", Type: artw.ESELongLong})
		for _, c := range []string{"NumReadOperations", "NumWriteOperations", "NumberOfFlushes"} {
			usageCols = append(usageCols, artw.ESEColumn{Name: side + c, Type: artw.ESELong})
		}
	}
	type use struct {
		at                       string
		app, user                int
		fgCycles, bgCycles, face uint64
		fgRead, fgWrote          uint64
		bgRead, bgWrote          uint64
	}
	uses := []use{
		{"09:00:00", idChrome, idIcarus, 41_220_118_004, 3_102_448_915, 1_512_000_000, 52_404_224, 6_918_144, 1_048_576, 204_800},
		{"09:00:00", idExplorer, idIcarus, 2_840_115_772, 1_022_917_406, 1_890_000_000, 9_437_184, 1_310_720, 409_600, 73_728},
		{"09:00:00", idProcdump, idIcarus, 188_402_517, 0, 0, 1_253_376, 0, 0, 0},
		{"10:00:00", idChrome, idIcarus, 12_506_334_018, 2_870_220_193, 610_000_000, 8_388_608, 2_097_152, 524_288, 98_304},
		{"11:00:00", idPowerShell, idIcarus, 6_104_882_310, 412_007_955, 420_000_000, 3_145_728, 442_368, 0, 0},
		{"11:00:00", idUpd, idIcarus, 0, 2_380_551_207, 0, 0, 0, 2_097_152, 413_696},
		{"12:00:00", idProcdump, idIcarus, 902_115_380, 0, 0, 1_253_376, 6_291_456, 0, 0},
		{"12:00:00", idUpd, idIcarus, 0, 19_442_870_115, 0, 0, 0, 47_185_920, 819_200},
		{"13:00:00", idUpd, idIcarus, 0, 3_015_664_982, 0, 0, 0, 7_864_320, 155_648},
	}
	usage := artw.ESETable{Name: "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", Columns: usageCols}
	for i, u := range uses {
		ops := func(n uint64) int { return int(n/65536) + 1 }
		usage.Rows = append(usage.Rows, []any{i + 1, at(u.at), u.app, u.user, u.fgCycles, u.bgCycles, u.face,
			int(u.fgCycles / 2_000_000), int(u.bgCycles / 2_000_000),
			u.fgRead, u.fgWrote, ops(u.fgRead), ops(u.fgWrote), 2,
			u.bgRead, u.bgWrote, ops(u.bgRead), ops(u.bgWrote), 1})
	}

	// The office Wi-Fi: interface type 71 (wireless), profile 268435458.
	const luid, profile = uint64(71)<<48 | 1<<24, 268435458
	netCols := []artw.ESEColumn{{Name: "AutoIncId", Type: artw.ESELong}, {Name: "TimeStamp", Type: artw.ESEDateTime},
		{Name: "AppId", Type: artw.ESELong}, {Name: "UserId", Type: artw.ESELong}, {Name: "InterfaceLuid", Type: artw.ESELongLong},
		{Name: "L2ProfileId", Type: artw.ESELong}, {Name: "L2ProfileFlags", Type: artw.ESELong},
		{Name: "BytesSent", Type: artw.ESELongLong}, {Name: "BytesRecvd", Type: artw.ESELongLong}}
	type traffic struct {
		at         string
		app        int
		sent, recv uint64
	}
	flows := []traffic{
		{"09:00:00", idChrome, 182_341, 3_912_744},
		{"10:00:00", idChrome, 96_502, 1_204_388},
		{"11:00:00", idPowerShell, 4_210, 438_912},
		{"11:00:00", idUpd, 1_211_904, 20_480},
		{"12:00:00", idUpd, 41_978_112, 61_440},
		{"13:00:00", idUpd, 7_352_320, 12_288},
	}
	network := artw.ESETable{Name: "{973F5D5C-1D90-4944-BE8E-24B94231A174}", Columns: netCols}
	for i, f := range flows {
		network.Rows = append(network.Rows, []any{i + 1, at(f.at), f.app, idIcarus, luid, profile, 0, f.sent, f.recv})
	}

	// The laptop joined the office Wi-Fi at 08:29:12 by its clock and stayed
	// on it; each hour's record repeats the start and the time so far.
	joined := at("08:29:12")
	connCols := []artw.ESEColumn{{Name: "AutoIncId", Type: artw.ESELong}, {Name: "TimeStamp", Type: artw.ESEDateTime},
		{Name: "AppId", Type: artw.ESELong}, {Name: "UserId", Type: artw.ESELong}, {Name: "InterfaceLuid", Type: artw.ESELongLong},
		{Name: "L2ProfileId", Type: artw.ESELong}, {Name: "ConnectedTime", Type: artw.ESELong},
		{Name: "ConnectStartTime", Type: artw.ESELongLong}, {Name: "L2ProfileFlags", Type: artw.ESELong}}
	conn := artw.ESETable{Name: "{DD6636C4-8929-4683-974E-22C046A43763}", Columns: connCols}
	for i, h := range []string{"09:00:00", "10:00:00", "11:00:00", "12:00:00", "13:00:00"} {
		t := at(h)
		conn.Rows = append(conn.Rows, []any{i + 1, t, 0, idSystem, luid, profile, int(t.Sub(joined) / time.Second), filetime(joined), 0})
	}
	return artw.ESE([]artw.ESETable{ids, usage, network, conn}, at("08:00:00").AddDate(0, -9, 0))
}

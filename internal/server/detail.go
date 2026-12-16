package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

// loginDetail builds the 65-field (0..64) '^'-separated settings string that
// Output Messenger clients read from the SASL success element's Detail attribute
// (OM.OMLinkServerPro.decompiled.cs:56858-56921; frmMain.cs:9970-10122 requires
// >=50 fields and crashes on 49). Every user-controlled field is escaped with
// presenceReplaceData so embedded '^' or '|' cannot corrupt field alignment.
func loginDetail(cfg config.Config, u *store.User, deviceID string) string {
	const fields = 65
	f := make([]string, fields)
	now := time.Now()
	f[0] = "1"
	f[1] = strconv.FormatInt(u.ID, 10)
	f[2] = presenceReplaceData(cfg.UserJID(u.ID))
	f[3] = presenceReplaceData(u.Username)
	f[4] = presenceReplaceData(u.DisplayName)
	f[5] = presenceReplaceData(u.GroupName)
	f[6] = presenceReplaceData(u.Gender)
	f[7] = presenceReplaceData(u.Email)
	f[8] = presenceReplaceData(u.Phone)
	f[9] = presenceReplaceData(u.PersonalMessage)
	f[10] = ""
	f[11] = presenceReplaceData(cfg.CompanyName)
	f[12] = presenceReplaceData(u.Role)
	f[13] = "0"
	f[14] = ""
	f[15] = "30"
	f[16] = "0"
	f[17] = "1"
	f[18] = "0"
	f[19] = "0"
	f[20] = "0"
	f[21] = "0"
	f[22] = "0"
	f[23] = "1"
	f[24] = "0"
	f[25] = now.UTC().Format("2006-01-02 15:04:05")
	f[26] = presenceReplaceData(cfg.ServerVersion)
	f[27] = "0"
	f[28] = "1"
	f[29] = "0"
	f[30] = "0"
	f[31] = "1" // saveLogOnServer: enables Phoenix server history sync
	f[32] = "1"
	f[33] = "0"
	f[34] = "1"
	f[35] = "1"
	f[36] = "0"
	f[37] = "0"
	f[38] = "0"
	f[39] = "1"
	f[40] = "1"
	f[41] = "0"
	f[42] = "0"
	f[43] = "0"
	f[44] = "0"
	f[45] = "0"
	f[46] = "0"
	f[47] = "1"
	f[48] = presenceReplaceData(deviceID)
	f[49] = ""
	f[50] = presenceReplaceData(u.Title)
	f[51] = "0"
	f[52] = "0"
	f[53] = "0"
	f[54] = ""
	f[55] = "1"
	f[56] = now.Format("-07:00")
	f[57] = "0"
	f[58] = "0"
	f[59] = "0"
	f[60] = "0"
	f[61] = "0"
	f[62] = "0"
	f[63] = "0"
	f[64] = presenceReplaceData(u.PhotoKey)
	return strings.Join(f, "^")
}

// presenceReplaceData escapes the '^' and '|' delimiters used in Detail and
// cmd="46" payloads, mirroring the official server's PresenceReplaceData.
func presenceReplaceData(s string) string {
	s = strings.ReplaceAll(s, "^", ">K>")
	s = strings.ReplaceAll(s, "|", ">P>")
	return s
}

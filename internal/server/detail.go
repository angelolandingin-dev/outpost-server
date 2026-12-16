package server

import (
	"strconv"
	"strings"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

// loginDetail builds the '^'-separated settings string that Output Messenger
// clients read from the SASL success element's Detail attribute
// (OM.Client SaslHandler reads GetAttribute("Detail"); frmMain.UserAuthenticated
// splits on '^'). Field positions mirror the official server's CS login reply.
//
//	[0]  company id
//	[1]  numeric server user id
//	[2]  user key / bare JID ("87@a")
//	[4]  display name
//	[5]  group/department name
//	[12] role ("A" admin, "M" manager, "" member)
//	[13] file block
//	[15] idle minutes
//	[16] change password allowed
//	[17] change email/phone allowed
//	[18] remote desktop, [19] voice, [20] video, [21] confidential
//	[22] display mobile status online
//	[23] change profile picture
//	[24] disable sign-out
//	[26] server version
//	[27] save file on server
//	[28] enable buzz
//	[29] previous group chat messages
//	[30] serverless communication
//	[31] save log on server
//	[32] enabled acknowledgement
//	[33] disallow paste
//	[34] enabled create chatroom
//	[35] enabled edit/delete messages
//	[36] IP range enabled
//	[37] network id
//	[38] hide user profile
//	[39] display all users tab
//	[40] can change chat background
//	[41] SSL VOIP server
//	[48] device id (optional)
func loginDetail(cfg config.Config, u *store.User) string {
	const fields = 49
	f := make([]string, fields)
	f[0] = "1"
	f[1] = strconv.FormatInt(u.ID, 10)
	f[2] = cfg.UserJID(u.ID)
	f[4] = u.DisplayName
	f[5] = u.GroupName
	f[12] = u.Role
	f[13] = "0"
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
	f[26] = cfg.ServerVersion
	f[27] = "0"
	f[28] = "1"
	f[29] = "0"
	f[30] = "0"
	f[31] = "0"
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
	return strings.Join(f, "^")
}

// presenceReplaceData protects the cmd='46' record delimiters ("|" and "^")
// inside personal messages, mirroring the official server's PresenceReplaceData.
func presenceReplaceData(s string) string {
	s = strings.ReplaceAll(s, "^", ">K>")
	s = strings.ReplaceAll(s, "|", ">P>")
	return s
}

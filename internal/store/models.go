package store

// Room is a persistent group-chat / MUC room (schema v3).
type Room struct {
	Key        string
	Name       string
	PhotoKey   string
	PinMessage string
	AdminOnly  bool
	AllowLeave bool
	CreatedBy  int64
	UpdatedAt  string // UTC "2006-01-02 15:04:05"
	IsActive   bool
}

// RoomMember is one user's membership row in a room.
type RoomMember struct {
	RoomKey     string
	UserID      int64
	Role        string // "O" owner, "A" admin, "M" member
	Notify      bool
	LastSeenAt  string // UTC "2006-01-02 15:04:05"
	IsActive    bool
	DisplayName string // populated by joins against users; not a column in room_members
}

// StoredMessage is a persisted direct or room message (schema v4).
type StoredMessage struct {
	ID            int64
	MsgID         string
	ConvoType     string // "dm" or "room"
	ConvoKey      string // "minUID:maxUID" for dm, room_key for room
	SenderID      int64
	RecipientID   int64 // 0 for rooms
	Body          string
	ReplyTo       string
	IsFile        bool
	FileMeta      string
	IsEdited      bool
	IsDeleted     bool
	ReactionsJSON string
	AckRequired   bool
	AckedByJSON   string
	Votes         string
	CreatedAt     string // UTC "2006-01-02 15:04:05"
	ModifiedAt    string // UTC "2006-01-02 15:04:05"
}

// StarredMessage is one entry in a user's personal starred list.
type StarredMessage struct {
	UserID    int64
	MsgID     string
	ConvoKey  string
	Body      string
	MType     string
	IsFile    bool
	IsRoom    bool
	CreatedAt string
}

// DmPin is one personal direct-message pin row (Output Messenger pins are
// personal-only).
type DmPin struct {
	UserID     int64
	PeerID     int64
	PinMessage string
	UpdatedAt  string
}

// RoomReader is one room "seen by" record: reader saw owner's message.
type RoomReader struct {
	OwnerUID   int64
	RoomKey    string
	MsgID      string
	ReaderUID  int64
	ReaderName string
	SeenAt     string
}

// ReadReceipt is one persisted read/ack/delivered/star receipt row.
type ReadReceipt struct {
	UserID    int64
	MsgID     string
	RMType    string // "S", "R", "A", "GA", "DL", "SR"
	RoomKey   string
	ActorUID  int64
	ActorName string
	UpdatedAt string
}

// UserSetting is one key/value user setting row (cmd 143 sync etc.).
type UserSetting struct {
	UserID    int64
	Key       string
	Value     string
	UpdatedAt string
}

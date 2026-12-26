package domain

import "time"

// User adalah identitas manusia. Bukan device.
type User struct {
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Locale      string    `json:"locale"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// Family adalah Family Space.
type Family struct {
	FamilyID    string    `json:"family_id"`
	Name        string    `json:"name"`
	OwnerUserID string    `json:"owner_user_id"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// FamilySummary = family + peran si aktor di dalamnya.
type FamilySummary struct {
	Family
	RoleKey string `json:"role"`
}

// FamilyMember menghubungkan user ke family dengan role. User != Device.
type FamilyMember struct {
	FamilyMemberID string    `json:"family_member_id"`
	FamilyID       string    `json:"family_id"`
	UserID         string    `json:"user_id"`
	DisplayName    string    `json:"display_name,omitempty"`
	Email          string    `json:"email,omitempty"`
	RoleKey        string    `json:"role"`
	Status         string    `json:"status"`
	AgeBand        string    `json:"age_band"`
	JoinedAt       time.Time `json:"joined_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AppRole = role sistem (definisi).
type AppRole struct {
	RoleKey     string `json:"role_key"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// RoleWithPermissions = role + permission efektif.
type RoleWithPermissions struct {
	RoleKey     string   `json:"role_key"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

// Invitation untuk bergabung ke family.
type Invitation struct {
	InvitationID string    `json:"invitation_id"`
	FamilyID     string    `json:"family_id"`
	InvitedEmail string    `json:"invited_email"`
	RoleKey      string    `json:"role"`
	Status       string    `json:"status"`
	ExpiresAt    time.Time `json:"expires_at"`
	CreatedAt    time.Time `json:"created_at"`
}

// FamilySettings menyimpan preferensi family (bukan source of truth domain lain).
type FamilySettings struct {
	Prefs     map[string]any `json:"prefs"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// AuditEntry adalah satu baris audit. Append-only.
type AuditEntry struct {
	AuditID    string         `json:"audit_id"`
	FamilyID   string         `json:"family_id"`
	ActorType  string         `json:"actor_type"`
	ActorID    string         `json:"actor_id"`
	Action     string         `json:"action"`
	Category   string         `json:"category"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	Result     string         `json:"result"`
	RequestID  string         `json:"request_id,omitempty"`
	IP         string         `json:"ip,omitempty"`
	UserAgent  string         `json:"user_agent,omitempty"`
	Details    map[string]any `json:"details"`
	Seq        int64          `json:"seq"`
	PrevHash   string         `json:"-"`
	EntryHash  string         `json:"-"`
	CreatedAt  time.Time      `json:"created_at"`
}

// Confirmation adalah dual-confirmation (B4).
type Confirmation struct {
	ConfirmationID string         `json:"confirmation_id"`
	FamilyID       string         `json:"family_id"`
	Kind           string         `json:"kind"`
	Status         string         `json:"status"`
	ExpiresAt      time.Time      `json:"expires_at"`
	CreatedAt      time.Time      `json:"created_at"`
	Payload        map[string]any `json:"payload"`
}

// TokenPair hasil autentikasi.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// AuthResult respons login/refresh.
type AuthResult struct {
	TokenPair
	User *User `json:"user"`
}

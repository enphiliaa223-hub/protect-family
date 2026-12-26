// Package domain — Device domain models (Phase 2 Step 1).
// Trust state MESIN terpisah dari koneksi (device-lifecycle.md RULE 4):
// trust_status = derajat kepercayaan; connection_status = ONLINE/OFFLINE koneksi.
package domain

import "time"

// ============================================================================
// Enumerasi trust status (state machine device-lifecycle.md §8).
// ============================================================================
const (
	DeviceTrustUnknown   = "UNKNOWN"
	DeviceTrustPending   = "PENDING"
	DeviceTrustTrusted   = "TRUSTED"
	DeviceTrustSuspended = "SUSPENDED"
	DeviceTrustRejected  = "REJECTED"
	DeviceTrustRevoked   = "REVOKED"
)

// Seluruh nilai trust yang valid (CHECK constraint SQL 0003 harus sinkron).
var ValidDeviceTrustStatus = []string{
	DeviceTrustUnknown, DeviceTrustPending, DeviceTrustTrusted,
	DeviceTrustSuspended, DeviceTrustRejected, DeviceTrustRevoked,
}

// ============================================================================
// Enumerasi koneksi (TERPISAH dari trust; online ≠ trusted).
// ============================================================================
const (
	DeviceConnOnline  = "ONLINE"
	DeviceConnOffline = "OFFLINE"
)

var ValidDeviceConnectionStatus = []string{DeviceConnOnline, DeviceConnOffline}

// ============================================================================
// Platform device (kosakata persis CHECK constraint SQL 0003).
// ============================================================================
const (
	DevicePlatformAndroid = "ANDROID"
	DevicePlatformIOS     = "IOS"
	DevicePlatformWindows = "WINDOWS"
	DevicePlatformMacOS   = "MACOS"
	DevicePlatformLinux   = "LINUX"
	DevicePlatformOther   = "OTHER"
)

var ValidDevicePlatform = []string{
	DevicePlatformAndroid, DevicePlatformIOS, DevicePlatformWindows,
	DevicePlatformMacOS, DevicePlatformLinux, DevicePlatformOther,
}

// ============================================================================
// Permission keys device/group (RBAC; sync dengan seed 0003 + permissions.md).
// ============================================================================
const (
	PermDeviceRead      = "device:read"
	PermDevicePair      = "device:pair"
	PermDeviceControl   = "device:control"
	PermDeviceSuspend   = "device:suspend"
	PermDeviceUnsuspend = "device:unsuspend"
	PermDeviceRevoke    = "device:revoke"
	PermDeviceHistory   = "device:history"
	PermDeviceTransfer  = "device:transfer"
	// PermDeviceRotate = rotasi credential (ganti key material device).
	// Terpisah dari PermDeviceRevoke: rotasi MENJAGA device tetap bisa
	// autentikasi dengan key baru, sedangkan revoke MEMUTUSKAN akses.
	PermDeviceRotate   = "device:rotate"
	PermGroupManage    = "group:manage"
	PermPairingApprove = "pairing:approve"
)

var DevicePermissionKeys = []string{
	PermDeviceRead, PermDevicePair, PermDeviceControl,
	PermDeviceSuspend, PermDeviceUnsuspend, PermDeviceRevoke,
	PermDeviceHistory, PermDeviceTransfer, PermDeviceRotate,
	PermGroupManage, PermPairingApprove,
}

// ============================================================================
// Status lifecycle DeviceCredential.
//
// PENTING: credential status BUKAN device trust_status. Keduanya dicek
// terpisah saat autentikasi:
//   - Device TRUSTED + credential REVOKED  -> device tak bisa autentikasi.
//   - Device PENDING  + credential ACTIVE   -> device tak bisa autentikasi
//     (memiliki key sah, tetapi belum dipercaya).
//
// Tidak ada satu state yang meng-imply state lain.
//
// NOT_ISSUED sengaja TIDAK menjadi baris database: credential selalu terbit
// saat enrollment, jadi "belum punya credential" adalah kondisi sebelum
// device_created, bukan state baris.
// ============================================================================
const (
	// CredentialActive = credential valid, bisa dipakai autentikasi selama
	// device-nya TRUSTED dan not_after belum lewat.
	CredentialActive = "ACTIVE"
	// CredentialRotated = key digantikan lewat rotasi. TERMINAL: key lama
	// ditolak selamanya, dan tidak bisa diaktifkan kembali.
	CredentialRotated = "ROTATED"
	// CredentialRevoked = dicabut (penyalahgunaan, ganti device, dsb).
	// TERMINAL.
	CredentialRevoked = "REVOKED"
	// CredentialExpired = not_after sudah lewat. Berbeda dari REVOKED:
	// mungkin dipulihkan lewat rotasi (credential baru), sedangkan REVOKED
	// mengharuskan enrollment ulang.
	CredentialExpired = "EXPIRED"
)

// ValidDeviceCredentialStatus = nilai yang lolos CHECK constraint SQL 0006.
var ValidDeviceCredentialStatus = []string{
	CredentialActive, CredentialRotated, CredentialRevoked, CredentialExpired,
}

// CredentialSkew = toleransi jam untuk batas-batas masa berlaku credential
// (not_before dan not_after).
//
// CATATAN KEAMANAN: toleransi ini hanya mem-shortcircuit penolakan, tidak
// memperpanjang credential. Untuk not_after, credential yang sudah lewat
// TIDAK pernah dihidupkan kembali oleh toleransi ini (lihat credential.go
// signatureNotYetExpired). Untuk not_before, credential yang belum mulai
// berlaku tidak boleh dipaksa aktif lebih awal kecuali dalam toleransi ini.
const CredentialSkew = 60 * time.Second

// ============================================================================
// Device (entitas; trust terpisah dari koneksi).
// ============================================================================
type Device struct {
	DeviceID         string     `json:"device_id"`
	FamilyID         string     `json:"family_id"`
	OwnerUserID      string     `json:"owner_user_id,omitempty"`
	Name             string     `json:"name"`
	Platform         string     `json:"platform"`
	OSVersion        string     `json:"os_version"`
	AgentVersion     string     `json:"agent_version"`
	Model            string     `json:"model"`
	TrustStatus      string     `json:"trust_status"`
	ConnectionStatus string     `json:"connection_status"`
	EnrolledAt       *time.Time `json:"enrolled_at,omitempty"`
	LastSeenAt       *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokeReason     string     `json:"revoke_reason,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// DeviceCredential = X509 / pinned key device, satu ACTIVE per device.
//
// PublicKeyPEM tidak pernah diserialisasi ke API: public key bukan rahasia,
// tetapi tidak ada kebutuhan untuk mengexpos-nya lewat endpoint web. Field ini
// hanya dipakai di dalam server (verifikasi signature).
type DeviceCredential struct {
	CredentialID string `json:"credential_id"`
	DeviceID     string `json:"device_id"`
	// Status = lifecycle credential (ACTIVE/ROTATED/REVOKED/EXPIRED).
	// Bukan trust device; lihat catatan const di atas file ini.
	Status         string     `json:"status"`
	CredentialType string     `json:"credential_type"`
	PublicKeyPEM   string     `json:"-"`
	Fingerprint    string     `json:"fingerprint"`
	KeyID          string     `json:"key_id"`
	IssuedAt       time.Time  `json:"issued_at"`
	// NotBefore = awal masa berlaku. Credential belum boleh dipakai sebelum
	// waktu ini. Default = issued_at, jadi pada alur normal jendela validity
	// credential mulai tepat saat terbit.
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	// RotatedFromCredentialID = credential yang digantikan (lineage rotasi).
	RotatedFromCredentialID string     `json:"rotated_from_credential_id,omitempty"`
	RevokedAt               *time.Time `json:"revoked_at,omitempty"`
	RevokeReason            string     `json:"revoke_reason,omitempty"`
	CreatedAt               time.Time  `json:"created_at"`
}

// Usable = apakah credential secara lifecycle boleh dipakai. Ditolak bila:
//   - status terminal (ROTATED/REVOKED), atau status bukan ACTIVE;
//   - not_after sudah terlewati;
//   - not_before belum tercapai (credential belum mulai berlaku).
//
// Parameter now WAJIB berasal dari jam server dalam UTC. Waktu client tidak
// pernah dipakai: device yang mengatur jamnya salah tidak boleh mendapat
// credential yang dianggap masih hidup, dan tidak boleh memakai credential
// yang belum waktunya berlaku.
func (c *DeviceCredential) Usable(now time.Time) bool {
	if c.Status != CredentialActive {
		return false
	}
	// Bandingkan dalam UTC eksplisit agar tidak terpengaruh lokasi waktu proses.
	nowUTC := now.UTC()
	// Toleransi skew yang sama dengan batas not_after: credential yang baru
	// mulai berlaku dalam hitungan detik tidak ditolak karena presisi jam.
	if c.NotBefore != nil && nowUTC.Add(CredentialSkew).Before(c.NotBefore.UTC()) {
		return false
	}
	if c.NotAfter == nil {
		return true
	}
	return nowUTC.Before(c.NotAfter.UTC())
}

// PairingSession = sesi pairing satu-kali (kode disimpan HANYA sebagai hash).
type PairingSession struct {
	PairingID        string     `json:"pairing_id"`
	FamilyID         string     `json:"family_id"`
	CreatedBy        string     `json:"created_by"`
	CodeHash         string     `json:"-"`
	ExpiresAt        time.Time  `json:"expires_at"`
	MaxUses          int        `json:"max_uses"`
	Status           string     `json:"status"`
	UsedAt           *time.Time `json:"used_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	EnrolledDeviceID string     `json:"enrolled_device_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// DeviceGroup = grup device (cakupan policy, opsional awal).
type DeviceGroup struct {
	GroupID   string    `json:"group_id"`
	FamilyID  string    `json:"family_id"`
	Name      string    `json:"name"`
	Color     string    `json:"color"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DeviceGroupMember = keanggotaan device pada grup.
type DeviceGroupMember struct {
	GroupID   string    `json:"group_id"`
	DeviceID  string    `json:"device_id"`
	CreatedAt time.Time `json:"created_at"`
}

// DeviceSession = koneksi gateway WSS (koneksi ≠ trust).
type DeviceSession struct {
	SessionID      string         `json:"session_id"`
	DeviceID       string         `json:"device_id"`
	FamilyID       string         `json:"family_id"`
	ConnectedAt    time.Time      `json:"connected_at"`
	DisconnectedAt *time.Time     `json:"disconnected_at,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	PeerInfo       map[string]any `json:"peer_info,omitempty"`
}

// DeviceEvent = append-only event device (riwayat).
type DeviceEvent struct {
	EventID    string         `json:"event_id"`
	DeviceID   string         `json:"device_id"`
	FamilyID   string         `json:"family_id"`
	EventType  string         `json:"event_type"`
	Payload    map[string]any `json:"payload"`
	Seq        int64          `json:"seq"`
	OccurredAt time.Time      `json:"occurred_at"`
	CreatedAt  time.Time      `json:"created_at"`
}

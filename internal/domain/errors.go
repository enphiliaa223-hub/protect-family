// Package domain berisi model entitas dan error domain.
// model: JSON tags adalah kontrak respons API (RFC 9457 di httpapi).
package domain

// Kode error stabil (kontrak API). Frontend memetakan kode ini ke teks yang
// ramah pengguna; detail teknis ada di field Details.
const (
	CodeValidationError       = "VALIDATION_ERROR"
	CodeUnauthorized          = "AUTH_INVALID_TOKEN"
	CodeInvalidCredentials    = "AUTH_INVALID_CREDENTIALS"
	CodeTokenExpired          = "AUTH_TOKEN_EXPIRED"
	CodeTokenRevoked          = "AUTH_TOKEN_REVOKED"
	CodeRefreshReused         = "AUTH_REFRESH_REUSED"
	CodeForbidden             = "FORBIDDEN"
	CodeForbiddenScope        = "FORBIDDEN_SCOPE"
	CodeNotFound              = "NOT_FOUND"
	CodeConflict              = "CONFLICT"
	CodeEmailAlreadyExists    = "EMAIL_ALREADY_REGISTERED"
	CodeInvitationInvalid     = "INVITATION_INVALID"
	CodeInvitationExpired     = "INVITATION_EXPIRED"
	CodeInvitationUsed        = "INVITATION_USED"
	CodeConfirmationInvalid   = "CONFIRMATION_INVALID"
	CodeConfirmationExpired   = "CONFIRMATION_EXPIRED"
	CodeConfirmationCompleted = "CONFIRMATION_COMPLETED"
	CodeRateLimited           = "RATE_LIMITED"
	CodeUnprocessable         = "UNPROCESSABLE"
	CodeInternal              = "INTERNAL"

	// Pairing & enrollment (pairing.md §4). Sengaja dipisah agar UI dapat
	// memberi langkah perbaikan yang tepat (buat kode baru vs hubungi guardian).
	CodePairingInvalid     = "PAIRING_INVALID"
	CodePairingNotFound    = "PAIRING_NOT_FOUND"
	CodePairingExpired     = "PAIRING_EXPIRED"
	CodePairingAlreadyUsed = "PAIRING_ALREADY_USED"
	CodePairingRevoked     = "PAIRING_REVOKED"
	// CodeDeviceAlreadyEnrolled: kunci device sudah terdaftar (anti-cloning).
	CodeDeviceAlreadyEnrolled = "DEVICE_ALREADY_ENROLLED"
	// CodeDeviceInvalidState: transisi trust tidak sah untuk status saat ini.
	CodeDeviceInvalidState = "DEVICE_INVALID_STATE"

	// CodeCredentialInvalidState: operasi credential tidak sah untuk status
	// credential saat ini (mis. rotasi credential yang sudah ROTATED/REVOKED).
	// Credential state TIDAK sama dengan device state, jadi punya kode sendiri.
	CodeCredentialInvalidState = "CREDENTIAL_INVALID_STATE"
	// CodeCredentialExpired: credential melewati not_after. Dipisah dari
	// invalid-state agar UI bisa menawarkan "rotasi" bukan " enroll ulang".
	CodeCredentialExpired = "CREDENTIAL_EXPIRED"
	// CodeCredentialSignatureInvalid: signature device tidak cocok dengan
	// public key yang terdaftar. 401-family: kredensial ditolak.
	CodeCredentialSignatureInvalid = "CREDENTIAL_SIGNATURE_INVALID"
	// CodeCredentialNotYetValid: credential belum melewati not_before, jadi
	// belum boleh dipakai. Dipisah dari EXPIRED karena dua sisi jendela yang
	// berlawanan: EXPIRED berarti "perlu rotasi", NOT_YET_VALID biasanya
	// berarti "menunggu atau salah issuance".
	CodeCredentialNotYetValid = "CREDENTIAL_NOT_YET_VALID"
)

// Error adalah domain error dengan kode stabil (RFC 9457 style).
type Error struct {
	Code    string
	Status  int
	Message string
	Details map[string]any
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func NewError(code string, status int, msg string) *Error {
	return &Error{Code: code, Status: status, Message: msg}
}

func ValidationError(msg string, details map[string]any) *Error {
	return &Error{Code: CodeValidationError, Status: 400, Message: msg, Details: details}
}

func NotFound(msg string) *Error {
	return &Error{Code: CodeNotFound, Status: 404, Message: msg}
}

func Forbidden(msg string) *Error {
	return &Error{Code: CodeForbidden, Status: 403, Message: msg}
}

func ForbiddenScope(msg string) *Error {
	return &Error{Code: CodeForbiddenScope, Status: 403, Message: msg}
}

func Unauthorized(code, msg string) *Error {
	return &Error{Code: code, Status: 401, Message: msg}
}

// Internal memastikan detail kesalahan asli tidak bocor ke klien.
func Internal(msg string) *Error {
	return &Error{Code: CodeInternal, Status: 500, Message: msg}
}

// ============================================================================
// Helper error pairing/enrollment.
// PairingInvalid  : bentuk/isi kode tidak valid (400) — kesalahan klien.
// PairingNotFound : sesi tidak ada ATAU kode tidak cocok (404). Keduanya
//
//	disembunyikan di balik kode+pesan yang sama agar penyerang tidak bisa
//	menentukan keberadaan sesi (anti-enumeration).
//
// PairingExpired / PairingAlreadyUsed / PairingRevoked : 409 dengan alasan
//
//	spesifik karena pengguna sudah memegang kode sah dan perlu tahu langkah
//	berikutnya (pairing.md §4).
//
// ============================================================================
func PairingInvalid(msg string) *Error {
	return &Error{Code: CodePairingInvalid, Status: 400, Message: msg}
}

func PairingNotFound(msg string) *Error {
	return &Error{Code: CodePairingNotFound, Status: 404, Message: msg}
}

func PairingExpired(msg string) *Error {
	return &Error{Code: CodePairingExpired, Status: 409, Message: msg}
}

func PairingAlreadyUsed(msg string) *Error {
	return &Error{Code: CodePairingAlreadyUsed, Status: 409, Message: msg}
}

func PairingRevoked(msg string) *Error {
	return &Error{Code: CodePairingRevoked, Status: 409, Message: msg}
}

func DeviceAlreadyEnrolled(msg string) *Error {
	return &Error{Code: CodeDeviceAlreadyEnrolled, Status: 409, Message: msg}
}

func DeviceInvalidState(msg string) *Error {
	return &Error{Code: CodeDeviceInvalidState, Status: 409, Message: msg}
}

// CredentialInvalidState = 409: operasi credential tidak sah untuk status
// credential saat ini.
func ErrCredentialInvalidState(msg string) *Error {
	return &Error{Code: CodeCredentialInvalidState, Status: 409, Message: msg}
}

// ErrCredentialExpired = 401: credential melewati not_after.
func ErrCredentialExpired(msg string) *Error {
	return &Error{Code: CodeCredentialExpired, Status: 401, Message: msg}
}

// ErrCredentialNotYetValid = 401: credential belum melewati not_before.
func ErrCredentialNotYetValid(msg string) *Error {
	return &Error{Code: CodeCredentialNotYetValid, Status: 401, Message: msg}
}

// CredentialSignatureInvalid = 401: signature tidak cocok dengan public key
// yang terdaftar pada credential.
func ErrCredentialSignatureInvalid(msg string) *Error {
	return &Error{Code: CodeCredentialSignatureInvalid, Status: 401, Message: msg}
}

// CredentialDeviceMismatch = 403: credential ada dan sah, tetapi bukan milik
// device yang diklaim. Sengaja BUKAN 404: pemanggil sudah membuktikan
// keberadaan credential, jadi menyamarkan sebagai "tidak ada" tidak menambah
// keamanan dan justru menyulitkan diagnosis.
func ErrCredentialDeviceMismatch(msg string) *Error {
	return &Error{Code: "CREDENTIAL_DEVICE_MISMATCH", Status: 403, Message: msg}
}

// Empty / status enumerations.
const (
	UserStatusActive    = "ACTIVE"
	UserStatusSuspended = "SUSPENDED"
	UserStatusDeleted   = "DELETED"
)

const (
	MemberStatusActive  = "ACTIVE"
	MemberStatusPending = "PENDING"
	MemberStatusRemoved = "REMOVED"
)

const (
	AgeBandAdult       = "ADULT"
	AgeBandMinor       = "MINOR"
	AgeBandUnspecified = "UNSPECIFIED"
)

const (
	FamilyStatusActive    = "ACTIVE"
	FamilyStatusSuspended = "SUSPENDED"
	FamilyStatusClosed    = "CLOSED"
)

// Kategori audit (retensi berbeda per kategori, lihat privacy.md).
const (
	AuditActivity = "activity"
	AuditSecurity = "security"
	AuditMember   = "member"
	AuditDevice   = "device"
	AuditPolicy   = "policy"
	AuditAssist   = "assist"
)

const (
	AuditResultSuccess = "SUCCESS"
	AuditResultDenied  = "DENIED"
	AuditResultFailed  = "FAILED"
)

const (
	ActorUser   = "USER"
	ActorDevice = "DEVICE"
	ActorSystem = "SYSTEM"
)

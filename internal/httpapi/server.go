// Package httpapi: HTTP API layer (routing, middleware, handlers).
// Authorisasi selalu diverifikasi oleh service di server-side.
package httpapi

import (
	"log/slog"
	"net/http"

	"familycontrol/internal/audit"
	"familycontrol/internal/authn"
	"familycontrol/internal/authz"
	"familycontrol/internal/config"
	"familycontrol/internal/device"
	"familycontrol/internal/family"
	"familycontrol/internal/idempotency"
	"familycontrol/internal/ratelimit"

	"github.com/jackc/pgx/v5/pgxpool"
)

type middleware func(http.Handler) http.Handler

// Server merangkai seluruh dependensi HTTP.
type Server struct {
	cfg       *config.Config
	log       *slog.Logger
	pool      *pgxpool.Pool
	authnSvc  *authn.Service
	familySvc *family.Service
	deviceSvc *device.Service
	auditSvc  *audit.Service
	resolver  *authz.Resolver
	limiter   ratelimit.Limiter
	idem      *idempotency.Store
}

// Deps menyatukan dependensi untuk konstruksi Server.
type Deps struct {
	Config      *config.Config
	Logger      *slog.Logger
	Pool        *pgxpool.Pool
	Authn       *authn.Service
	Family      *family.Service
	Device      *device.Service
	Audit       *audit.Service
	Resolver    *authz.Resolver
	Limiter     ratelimit.Limiter
	Idempotency *idempotency.Store
}

// New membuat Server.
func New(d Deps) *Server {
	return &Server{
		cfg: d.Config, log: d.Logger, pool: d.Pool, authnSvc: d.Authn,
		familySvc: d.Family, deviceSvc: d.Device, auditSvc: d.Audit,
		resolver: d.Resolver,
		limiter:  d.Limiter, idem: d.Idempotency,
	}
}

// chain menerapkan middleware dari luar ke dalam.
func (s *Server) chain(h http.Handler, mws ...middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// Handler membangun router penuh.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok"})
	})

	// --- publik: rate limit per IP ---
	mux.Handle("POST /api/v1/auth/register", s.chain(http.HandlerFunc(s.handleRegister), s.rateLimitPublic))
	mux.Handle("POST /api/v1/auth/login", s.chain(http.HandlerFunc(s.handleLogin), s.rateLimitPublic))
	mux.Handle("POST /api/v1/auth/refresh", s.chain(http.HandlerFunc(s.handleRefresh), s.rateLimitPublic))

	// --- publik: enrollment device via kode pairing ---
	// Device belum punya sesi saat enrollment, jadi endpoint ini wajib publik.
	// Dibatasi ketat per-IP (lihat rateLimitPairingRedeem) dan SELALU menghasilkan
	// device PENDING: possess code tidak sama dengan dipercaya.
	mux.Handle("POST /api/v1/bootstrap/enroll",
		s.chain(http.HandlerFunc(s.handleBootstrapEnroll), s.rateLimitPairingRedeem))

	// --- berautentikasi: rate limit per user ---
	authed := func(h http.Handler, mws ...middleware) http.Handler {
		return s.chain(h, append([]middleware{s.auth, s.rateLimitUser}, mws...)...)
	}

	mux.Handle("POST /api/v1/auth/logout", authed(http.HandlerFunc(s.handleLogout), s.idempotencyMiddle))
	mux.Handle("GET /api/v1/me", authed(http.HandlerFunc(s.handleMe)))
	mux.Handle("GET /api/v1/families", authed(http.HandlerFunc(s.handleListFamilies)))
	mux.Handle("POST /api/v1/families", authed(http.HandlerFunc(s.handleCreateFamily), s.idempotencyMiddle))
	mux.Handle("GET /api/v1/family/{family_id}", authed(http.HandlerFunc(s.handleGetFamily)))
	mux.Handle("GET /api/v1/family/{family_id}/members", authed(http.HandlerFunc(s.handleMembers)))
	mux.Handle("PATCH /api/v1/family/{family_id}/members/{member_id}", authed(http.HandlerFunc(s.handleUpdateMemberRole), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/invitations", authed(http.HandlerFunc(s.handleCreateInvitation), s.idempotencyMiddle))
	mux.Handle("GET /api/v1/family/{family_id}/invitations", authed(http.HandlerFunc(s.handleListInvitations)))
	mux.Handle("POST /api/v1/invitations/accept", authed(http.HandlerFunc(s.handleAcceptInvitation), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/confirmations/{confirmation_id}", authed(http.HandlerFunc(s.handleApproveConfirmation), s.idempotencyMiddle))
	mux.Handle("GET /api/v1/family/{family_id}/roles", authed(http.HandlerFunc(s.handleRoles)))
	mux.Handle("GET /api/v1/family/{family_id}/settings", authed(http.HandlerFunc(s.handleGetSettings)))
	mux.Handle("PATCH /api/v1/family/{family_id}/settings", authed(http.HandlerFunc(s.handleUpdateSettings), s.idempotencyMiddle))
	mux.Handle("GET /api/v1/family/{family_id}/confirmations", authed(http.HandlerFunc(s.handleListConfirmations)))
	mux.Handle("GET /api/v1/family/{family_id}/audit", authed(http.HandlerFunc(s.handleListAudit)))

	// --- device registry + pairing (semua family-scoped, otorisasi di service) ---
	mux.Handle("GET /api/v1/family/{family_id}/devices", authed(http.HandlerFunc(s.handleListDevices)))
	mux.Handle("POST /api/v1/family/{family_id}/devices", authed(http.HandlerFunc(s.handleCreateDevice), s.idempotencyMiddle))
	mux.Handle("GET /api/v1/family/{family_id}/devices/{device_id}", authed(http.HandlerFunc(s.handleGetDevice)))
	mux.Handle("PATCH /api/v1/family/{family_id}/devices/{device_id}", authed(http.HandlerFunc(s.handleUpdateDeviceInfo), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/approve", authed(http.HandlerFunc(s.handleApproveDevice), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/reject", authed(http.HandlerFunc(s.handleRejectDevice), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/suspend", authed(http.HandlerFunc(s.handleSuspendDevice), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/unsuspend", authed(http.HandlerFunc(s.handleUnsuspendDevice), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/revoke", authed(http.HandlerFunc(s.handleRevokeDevice), s.idempotencyMiddle)) // Credential lifecycle (Step 4). Rotate butuh device:rotate, revoke butuh
	// device:revoke — dicek di service, bukan di handler. Tidak ada endpoint
	// yang mengembalikan secret, dan tidak ada endpoint auth device (Gateway).
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/credentials/rotate",
		authed(http.HandlerFunc(s.handleRotateCredential), s.idempotencyMiddle))
	mux.Handle("POST /api/v1/family/{family_id}/devices/{device_id}/credentials/revoke",
		authed(http.HandlerFunc(s.handleRevokeCredential), s.idempotencyMiddle))

	// Pairing sessions. one-time code hanya Issu di sini dan langsung di-revoke
	// oleh agent; database menyimpan HMAC saja.
	mux.Handle("POST /api/v1/family/{family_id}/pairing-sessions",
		authed(http.HandlerFunc(s.handleCreatePairing), s.rateLimitPairingCreate, s.idempotencyMiddle))
	mux.Handle("GET /api/v1/family/{family_id}/pairing-sessions", authed(http.HandlerFunc(s.handleListPairings)))
	mux.Handle("POST /api/v1/family/{family_id}/pairing-sessions/{pairing_id}/revoke",
		authed(http.HandlerFunc(s.handleRevokePairing), s.idempotencyMiddle))

	var h http.Handler = mux
	h = s.meta(h)
	h = s.requestID(h)
	h = s.accessLog(h)
	h = s.recovery(h)
	return h
}

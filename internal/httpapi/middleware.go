package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"time"

	"familycontrol/internal/authn"
	"familycontrol/internal/domain"
)

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeySession
	ctxKeyMeta
)

// requestIDFrom mengambil request id dari context.
func requestIDFrom(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyRequestID).(string)
	return v
}

// sessionFrom mengambil sesi dari context.
func sessionFrom(ctx context.Context) *authn.Session {
	v, _ := ctx.Value(ctxKeySession).(*authn.Session)
	return v
}

// metaFrom mengambil metadata request (untuk audit) dari context.
func metaFrom(ctx context.Context) (ip, ua, rid string) {
	m, _ := ctx.Value(ctxKeyMeta).(Meta)
	return m.IP, m.UserAgent, m.RequestID
}

// Meta adalah metadata request lintas service.
type Meta struct {
	IP        string
	UserAgent string
	RequestID string
}

func clientIP(r *http.Request) string {
	if h := r.Header.Get("X-Forwarded-For"); h != "" {
		return firstCSV(h)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func firstCSV(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			return s[:i]
		}
	}
	return s
}

func genRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// recovery menangkap panic menjadi 500 (tanpa membocorkan detail).
func (s *Server) recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic", "err", rec, "path", r.URL.Path)
				writeProblem(w, domain.Internal("Terjadi kesalahan pada sistem"), requestIDFrom(r.Context()))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// requestID memastikan setiap request punya id korelasi.
func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rid := r.Header.Get("X-Request-Id")
		if rid == "" {
			rid = genRequestID()
		}
		w.Header().Set("X-Request-Id", rid)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, rid)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// accessLog mencatat request tanpa PII/body.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		s.log.Info("http",
			"req", requestIDFrom(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"dur", time.Since(start).Milliseconds(),
			"ip", clientIP(r),
		)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// meta membangun metadata audit untuk setiap request.
func (s *Server) meta(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := Meta{IP: clientIP(r), UserAgent: r.UserAgent(), RequestID: requestIDFrom(r.Context())}
		ctx := context.WithValue(r.Context(), ctxKeyMeta, m)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// rateLimitPublic: untuk endpoint publik authn (per IP).
func (s *Server) rateLimitPublic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.RateLimitEnabled {
			next.ServeHTTP(w, r)
			return
		}
		res, err := s.limiter.Allow(r.Context(), "rl:pub:"+clientIP(r), s.cfg.AuthLimit, s.cfg.AuthWindow)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if !res.Allowed {
			writeRateLimited(w, int(res.RetryAfter.Seconds())+1, requestIDFrom(r.Context()))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitUser: per-user pada endpoint berautentikasi.
func (s *Server) rateLimitUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.RateLimitEnabled || s.cfg.GeneralLimit <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		sess := sessionFrom(r.Context())
		if sess == nil {
			next.ServeHTTP(w, r)
			return
		}
		res, err := s.limiter.Allow(r.Context(), "rl:user:"+sess.UserID, s.cfg.GeneralLimit, s.cfg.GeneralWindow)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if !res.Allowed {
			writeRateLimited(w, int(res.RetryAfter.Seconds())+1, requestIDFrom(r.Context()))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitPairingRedeim: limiter ketat per-IP untuk endpoint bootstrap publik.
//
// Endpoint ini tidak punya identitas pemanggil, jadi satu-satunya pembatas
// online adalah IP. Batasnya sengaja jauh lebih kecil daripada rate limit auth
// umum karena setiap percobaan adalah tebakan kode pairing (security.md §9).
// Batas kedua ada di service: redeem_attempts per sesi dengan lockout otomatis.
func (s *Server) rateLimitPairingRedeem(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.RateLimitEnabled || s.cfg.PairingRedeemLimit <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		res, err := s.limiter.Allow(r.Context(), "rl:pair:redeem:"+clientIP(r),
			s.cfg.PairingRedeemLimit, s.cfg.PairingRedeemWindow)
		if err != nil {
			// Limiter gagal: fail-open pada rate limit, tapi redeem tetap punya
			// lockout per-sesi di service sebagai batas kedua.
			next.ServeHTTP(w, r)
			return
		}
		if !res.Allowed {
			writeRateLimited(w, int(res.RetryAfter.Seconds())+1, requestIDFrom(r.Context()))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitPairingCreate: limiter per-user untuk pembuatan sesi pairing, agar
// satu guard tidak bisa membanjiri family dengan kode yang belum terpakai.
func (s *Server) rateLimitPairingCreate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.RateLimitEnabled || s.cfg.PairingCreateLimit <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		sess := sessionFrom(r.Context())
		if sess == nil {
			next.ServeHTTP(w, r)
			return
		}
		res, err := s.limiter.Allow(r.Context(), "rl:pair:create:"+sess.UserID,
			s.cfg.PairingCreateLimit, s.cfg.PairingCreateWindow)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if !res.Allowed {
			writeRateLimited(w, int(res.RetryAfter.Seconds())+1, requestIDFrom(r.Context()))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// auth memvalidasi Bearer token dan menaruh sesi di context.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearerToken(r)
		if !ok {
			writeProblem(w, domain.Unauthorized(domain.CodeUnauthorized, "Sesi tidak valid"),
				requestIDFrom(r.Context()))
			return
		}
		sess, err := s.authnSvc.ValidateAccess(r.Context(), tok)
		if err != nil {
			writeProblem(w, err, requestIDFrom(r.Context()))
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeySession, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// idempotencyMiddle: replay-safe untuk POST/PATCH dengan header Idempotency-Key.
func (s *Server) idempotencyMiddle(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Idempotency-Key")
		if (r.Method != http.MethodPost && r.Method != http.MethodPatch) || key == "" {
			next.ServeHTTP(w, r)
			return
		}
		sess := sessionFrom(r.Context())
		if sess == nil {
			next.ServeHTTP(w, r)
			return
		}
		actor := sess.UserID

		stored, ok, err := s.idem.Get(r.Context(), key, actor)
		if err != nil {
			writeProblem(w, domain.Internal("Terjadi kesalahan pada sistem"), requestIDFrom(r.Context()))
			return
		}
		if ok {
			writeRawJSON(w, stored.Status, stored.Body)
			return
		}

		data, err := readAllLimit(r, 1<<20)
		if err != nil || len(data) > 1<<20 {
			writeProblem(w, domain.ValidationError("Ukuran permintaan terlalu besar", nil),
				requestIDFrom(r.Context()))
			return
		}
		sum := sha256.Sum256(append([]byte(r.Method+" "+r.URL.Path), data...))
		reqHash := hex.EncodeToString(sum[:])
		// body di-reset agar handler tetap dapat membacanya
		r.Body = io.NopCloser(bytes.NewReader(data))
		buf := &bodyCapturer{ResponseWriter: w, status: 200}
		next.ServeHTTP(buf, r)
		if buf.status >= 200 && buf.status < 500 {
			saved, err := s.idem.Save(r.Context(), key, actor, reqHash, buf.status, buf.Body())
			if err != nil {
				s.log.Warn("idempotency save", "err", err)
			} else if !saved {
				s.log.Warn("idempotency conflict", "key", key, "actor", actor)
			}
		}
	})
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && h[:7] == "Bearer " {
		return h[7:], true
	}
	return "", false
}

func readAllLimit(r *http.Request, n int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, n+1))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// bodyCapturer menangkap body respons untuk idempotency registry.
type bodyCapturer struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (b *bodyCapturer) WriteHeader(code int) {
	b.status = code
	b.ResponseWriter.WriteHeader(code)
}

func (b *bodyCapturer) Write(p []byte) (int, error) {
	b.body = append(b.body, p...)
	return b.ResponseWriter.Write(p)
}

func (b *bodyCapturer) Body() []byte { return b.body }

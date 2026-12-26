package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"familycontrol/internal/authz"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
)

// handleListAudit menampilkan jejak audit family (wajib permission audit:read).
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	familyID := r.PathValue("family_id")

	if _, err := s.resolver.Membership(r.Context(), sess.UserID, familyID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeProblem(w, domain.NotFound("Keluarga tidak ditemukan"), requestIDFrom(r.Context()))
			return
		}
		writeProblem(w, domain.Internal("Terjadi kesalahan pada sistem"), requestIDFrom(r.Context()))
		return
	}
	perms, err := s.resolver.Permissions(r.Context(), sess.UserID, familyID)
	if err != nil {
		writeProblem(w, domain.Internal("Terjadi kesalahan pada sistem"), requestIDFrom(r.Context()))
		return
	}
	if !perms[authz.PermAuditRead] {
		writeProblem(w, domain.ForbiddenScope("Hak audit tidak mencukupi"), requestIDFrom(r.Context()))
		return
	}

	limit := 50
	offset := 0
	category := r.URL.Query().Get("category")
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 200 {
			limit = n
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}

	entries, err := s.auditSvc.List(r.Context(), familyID, category, limit, offset)
	if err != nil {
		writeProblem(w, domain.Internal("Terjadi kesalahan pada sistem"), requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items []domain.AuditEntry `json:"items"`
	}{Items: entries})
}

package httpapi

import (
	"net/http"

	"familycontrol/internal/authn"
	"familycontrol/internal/domain"
)

func authnMeta(r *http.Request) authn.Meta {
	ip, ua, rid := metaFrom(r.Context())
	return authn.Meta{IP: ip, UserAgent: ua, RequestID: rid}
}

// handleRegister membuat akun baru.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Locale      string `json:"locale"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	user, tokens, err := s.authnSvc.Register(r.Context(), req.Email, req.Password, req.DisplayName, req.Locale, authnMeta(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		User         *domain.User `json:"user"`
		AccessToken  string       `json:"access_token"`
		RefreshToken string       `json:"refresh_token"`
	}{User: user, AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken})
}

// handleLogin membuat sesi baru.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	res, err := s.authnSvc.Login(r.Context(), req.Email, req.Password, authnMeta(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleRefresh memperbarui sepasang token.
func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	res, err := s.authnSvc.Refresh(r.Context(), req.RefreshToken, authnMeta(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleLogout menutup sesi aktif (access + refresh chain).
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if err := s.authnSvc.Logout(r.Context(), sess.UserID, sess.SessionID, authnMeta(r)); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleMe mengembalikan identitas user + daftar family berikut perannya.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var u domain.User
	err := s.pool.QueryRow(r.Context(), `
		SELECT user_id, email, display_name, locale, status, created_at
		FROM users WHERE user_id = $1`, sess.UserID).
		Scan(&u.UserID, &u.Email, &u.DisplayName, &u.Locale, &u.Status, &u.CreatedAt)
	if err != nil {
		writeProblem(w, domain.Internal("Terjadi kesalahan pada sistem"), requestIDFrom(r.Context()))
		return
	}
	families, err := s.familySvc.ListFamilies(r.Context(), sess.UserID)
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*domain.User `json:"user"`
		Families     any `json:"families"`
	}{User: &u, Families: families})
}

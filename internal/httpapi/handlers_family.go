package httpapi

import (
	"net/http"

	"familycontrol/internal/domain"
	"familycontrol/internal/family"
)

func fm(r *http.Request) family.Meta {
	ip, ua, rid := metaFrom(r.Context())
	return family.Meta{IP: ip, UserAgent: ua, RequestID: rid}
}

// handleListFamilies menampilkan family dari user.
func (s *Server) handleListFamilies(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	list, err := s.familySvc.ListFamilies(r.Context(), sess.UserID)
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleCreateFamily membuat family baru (pembuat = OWNER).
func (s *Server) handleCreateFamily(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	fam, err := s.familySvc.CreateFamily(r.Context(), sess.UserID, req.Name, fm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, fam)
}

// handleGetFamily menampilkan detail family + peran aktor.
func (s *Server) handleGetFamily(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	fam, m, err := s.familySvc.GetFamily(r.Context(), sess.UserID, r.PathValue("family_id"))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Family     *domain.Family    `json:"family"`
		Membership map[string]string `json:"membership"`
	}{Family: fam, Membership: map[string]string{"role": m.RoleKey, "status": m.Status}})
}

// handleMembers menampilkan anggota family.
func (s *Server) handleMembers(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	list, err := s.familySvc.Members(r.Context(), sess.UserID, r.PathValue("family_id"))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleRoles menampilkan definisi role + permission efektif.
func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	roles, err := s.familySvc.RolesOverview(r.Context(), sess.UserID, r.PathValue("family_id"))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, roles)
}

// handleCreateInvitation membuat undangan anggota.
func (s *Server) handleCreateInvitation(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	inv, err := s.familySvc.CreateInvitation(r.Context(), sess.UserID, r.PathValue("family_id"), req.Email, req.Role, fm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

// handleListInvitations menampilkan undangan yang masih berlaku.
func (s *Server) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	list, err := s.familySvc.ListInvitations(r.Context(), sess.UserID, r.PathValue("family_id"))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleAcceptInvitation menerima undangan (token + age_band opsional).
func (s *Server) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Token   string `json:"token"`
		AgeBand string `json:"age_band"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	fam, m, err := s.familySvc.AcceptInvitation(r.Context(), sess.UserID, req.Token, req.AgeBand, fm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Family     *domain.Family    `json:"family"`
		Membership map[string]string `json:"membership"`
	}{Family: fam, Membership: map[string]string{"role": m.RoleKey, "status": m.Status}})
}

// handleUpdateMemberRole mengubah peran anggota (butuh persetujuan kedua).
func (s *Server) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	conf, err := s.familySvc.UpdateMemberRole(r.Context(), sess.UserID,
		r.PathValue("family_id"), r.PathValue("member_id"), req.Role, fm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusAccepted, conf)
}

// handleApproveConfirmation menyetujui/menolak konfirmasi peran.
func (s *Server) handleApproveConfirmation(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Approved *bool `json:"approved"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	if req.Approved == nil {
		writeProblem(w, domain.ValidationError("approved wajib diisi", nil), requestIDFrom(r.Context()))
		return
	}
	conf, err := s.familySvc.ApproveConfirmation(r.Context(), sess.UserID,
		r.PathValue("family_id"), r.PathValue("confirmation_id"), *req.Approved, fm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, conf)
}

// handleListConfirmations menampilkan konfirmasi (pending/approved/rejected).
func (s *Server) handleListConfirmations(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	filter := r.URL.Query().Get("status")
	list, err := s.familySvc.ListConfirmations(r.Context(), sess.UserID, r.PathValue("family_id"), filter)
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleGetSettings menampilkan preferensi family.
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	settings, err := s.familySvc.GetSettings(r.Context(), sess.UserID, r.PathValue("family_id"))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// handleUpdateSettings memperbarui preferensi family.
func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Prefs map[string]any `json:"prefs"`
	}
	if err := decodeBody(w, r, 64<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	if req.Prefs == nil {
		writeProblem(w, domain.ValidationError("prefs wajib diisi", nil), requestIDFrom(r.Context()))
		return
	}
	settings, err := s.familySvc.UpdateSettings(r.Context(), sess.UserID, r.PathValue("family_id"), req.Prefs, fm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

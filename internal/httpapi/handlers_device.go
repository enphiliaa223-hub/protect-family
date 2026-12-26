package httpapi

import (
	"net/http"

	"familycontrol/internal/device"
)

// dm menerjemahkan konteks request ke device.Meta untuk audit.
func dm(r *http.Request) device.Meta {
	ip, ua, rid := metaFrom(r.Context())
	return device.Meta{IP: ip, UserAgent: ua, RequestID: rid}
}

// handleCreateDevice mendaftarkan (enroll) device baru milik family.
func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Name     string `json:"name"`
		Platform string `json:"platform"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	dev, err := s.deviceSvc.Register(r.Context(), sess.UserID, r.PathValue("family_id"), req.Name, req.Platform, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, dev)
}

// handleListDevices menampilkan device milik family.
func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	list, err := s.deviceSvc.List(r.Context(), sess.UserID, r.PathValue("family_id"), dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleGetDevice menampilkan detail satu device.
func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	dev, err := s.deviceSvc.Get(r.Context(), sess.UserID, r.PathValue("family_id"), r.PathValue("device_id"), dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// handleUpdateDeviceInfo mengubah atribut device (nama/platform/trust level).
func (s *Server) handleUpdateDeviceInfo(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req map[string]any
	if err := decodeBody(w, r, 64<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	dev, err := s.deviceSvc.UpdateInfo(r.Context(), sess.UserID, r.PathValue("family_id"), r.PathValue("device_id"), req, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// handleApproveDevice menyetujui enrollment device PENDING menjadi TRUSTED.
//
// Handler ini TIDAK menerima kode pairing: persetujuan murni keputusan guard
// berizin di server. Kode pairing hanya berganti PENDING -> TRUSTED lewat
// service.ApproveEnrollment yang melakukan CAS pada trust_status.
func (s *Server) handleApproveDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	dev, err := s.deviceSvc.ApproveEnrollment(r.Context(), sess.UserID,
		r.PathValue("family_id"), r.PathValue("device_id"), dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// handleRejectDevice menolak enrollment PENDING menjadi REJECTED (reason wajib).
func (s *Server) handleRejectDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	dev, err := s.deviceSvc.RejectEnrollment(r.Context(), sess.UserID,
		r.PathValue("family_id"), r.PathValue("device_id"), req.Reason, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// handleSuspendDevice menonaktifkan device sementara.
func (s *Server) handleSuspendDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	dev, err := s.deviceSvc.Suspend(r.Context(), sess.UserID, r.PathValue("family_id"), r.PathValue("device_id"), req.Reason, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// handleUnsuspendDevice mengaktifkan kembali device yang ditangguhkan.
func (s *Server) handleUnsuspendDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	dev, err := s.deviceSvc.Unsuspend(r.Context(), sess.UserID, r.PathValue("family_id"), r.PathValue("device_id"), dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// handleRevokeDevice mencabut device dari family secara permanen.
func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	if _, err := s.deviceSvc.Revoke(r.Context(), sess.UserID, r.PathValue("family_id"), r.PathValue("device_id"), req.Reason, dm(r)); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleCreatePairing membuat sesi pairing one-time untuk enrollment device baru.
//
// Respons memuat raw code (QR payload + kode fallback 8 digit). Inilah SATU-SATUNYA
// waktu kode itu tersedia: database hanya menyimpan HMAC-nya.
func (s *Server) handleCreatePairing(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	cred, err := s.deviceSvc.CreatePairing(r.Context(), sess.UserID, r.PathValue("family_id"), dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, cred)
}

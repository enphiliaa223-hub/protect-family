package httpapi

import (
	"net/http"

	"familycontrol/internal/device"
)

// handleListPairings menampilkan sesi pairing milik family.
//
// Respons sengaja tidak pernah memuat code_hash/fallback_code_hash: hanya status
// dan masa berlaku (pairing.md §3).
func (s *Server) handleListPairings(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	list, err := s.deviceSvc.ListPairings(r.Context(), sess.UserID, r.PathValue("family_id"), dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// handleRevokePairing membatalkan sesi pairing yang belum dipakai.
func (s *Server) handleRevokePairing(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, 16<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	err := s.deviceSvc.RevokePairing(r.Context(), sess.UserID,
		r.PathValue("family_id"), r.PathValue("pairing_id"), req.Reason, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleBootstrapEnroll menukar kode pairing menjadi device PENDING.
//
// Endpoint ini PUBLIK (device belum punya sesi) dan karena itu dilindungi rate
// limit ketat per-IP. Hasilnya SELALU device PENDING: kode pairing yang valid
// hanya memberi hak mendaftar, bukan hak dipercaya. Untuk dipercaya, guard
// berizin pada /devices/{device_id}/approve harus menyetujuinya.
func (s *Server) handleBootstrapEnroll(w http.ResponseWriter, r *http.Request) {
	var req device.RedeemRequest
	if err := decodeBody(w, r, 32<<10, &req); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	res, err := s.deviceSvc.Redeem(r.Context(), req, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

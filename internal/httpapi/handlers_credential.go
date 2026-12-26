package httpapi

import (
	"net/http"
	"time"

	"familycontrol/internal/device"
)

// Handler credential (Step 4).
//
// Batas API yang disengaja:
//
//   - HANYA dua operasi: rotate dan revoke. Keduanya guarded oleh permission
//     di service, bukan di handler.
//   - TIDAK ada endpoint yang mengembalikan secret apa pun. Public key dan
//     fingerprint adalah data publik, tapi tidak ada kebutuhan untuk
//     mengexpos credential lewat API web sama sekali, jadi tidak ada.
//   - TIDAK ada endpoint autentikasi device. Authenticate() di
//     internal/device sengaja tidak diekspos di sini: transport-nya dibangun
//     di fase Gateway (belum di-approve).
//   - TIDAK ada endpoint delete credential. Credential dicabut (revoke),
//     tidak dihapus, karena riwayat pencabutan adalah bukti.

// handleRotateCredential memutar key material device.
//
// POST /api/v1/family/{family_id}/devices/{device_id}/credentials/rotate
//
// Body: { new_public_key_pem, proof_of_possession, nonce, issued_at }
//
// issued_at dipilih device (bukan jam server) karena proof-of-possession
// dibuktikan dengan private key di device; jam server akan membocorkan waktu
// server ke device. Kerentanan jam device ditangani uji freshness (5 menit)
// terhadap jam server, bukan dengan memaksa device memakai jam server.
//
// Butuh device:rotate. Response TIDAK memuat private key (server tidak punya).
func (s *Server) handleRotateCredential(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	familyID := r.PathValue("family_id")
	deviceID := r.PathValue("device_id")

	var body struct {
		NewPublicKeyPEM   string `json:"new_public_key_pem"`
		ProofOfPossession string `json:"proof_of_possession"`
		Nonce             string `json:"nonce"`
		// IssuedAt dipilih device dan masuk ke dalam message yang ditandatangani.
		// Server membandingkannya dengan jamnya sendiri (lihat validateProofFreshness).
		IssuedAt time.Time `json:"issued_at"`
	}
	if err := decodeBody(w, r, 16<<10, &body); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}

	res, err := s.deviceSvc.Rotate(r.Context(), sess.UserID, familyID, device.RotateRequest{
		DeviceID:          deviceID,
		NewPublicKeyPEM:   body.NewPublicKeyPEM,
		ProofOfPossession: body.ProofOfPossession,
		Nonce:             body.Nonce,
		IssuedAt:          body.IssuedAt,
	}, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"device_id":     res.DeviceID,
		"credential_id": res.CredentialID,
		"rotated_from":  res.RotatedFrom,
		"key_id":        res.KeyID,
		"issued_at":     res.IssuedAt,
		"not_after":     res.NotAfter,
		"status":        "ACTIVE",
	})
}

// handleRevokeCredential mencabut credential device.
//
// POST /api/v1/family/{family_id}/devices/{device_id}/credentials/revoke
//
// Body: { reason, credential_id? }
// Butuh device:revoke. Bila credential_id kosong, semua credential aktif device
// dicabut. Tidak mengubah status trust device.
func (s *Server) handleRevokeCredential(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	familyID := r.PathValue("family_id")
	deviceID := r.PathValue("device_id")

	var body struct {
		Reason       string `json:"reason"`
		CredentialID string `json:"credential_id"`
	}
	if err := decodeBody(w, r, 8<<10, &body); err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}

	res, err := s.deviceSvc.RevokeCredential(r.Context(), sess.UserID, familyID, device.RevokeRequest{
		DeviceID:     deviceID,
		CredentialID: body.CredentialID,
		Reason:       body.Reason,
	}, dm(r))
	if err != nil {
		writeProblem(w, err, requestIDFrom(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":           res.DeviceID,
		"revoked_credentials": res.RevokedCredentials,
		"count":               len(res.RevokedCredentials),
	})
}

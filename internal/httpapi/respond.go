package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"familycontrol/internal/domain"
)

// writeJSON menulis respons JSON.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// problem adalah bentuk error stabil (RFC 9457-style) dengan code yang
// dipetakan frontend ke bahasa yang ramah pengguna.
type problem struct {
	Type      string         `json:"type"`
	Status    int            `json:"status"`
	Title     string         `json:"title"`
	Code      string         `json:"code"`
	Details   map[string]any `json:"details,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
}

// titleDefault memetakan status ke judul default.
func titleDefault(status int) string {
	switch status {
	case 400:
		return "Permintaan tidak valid"
	case 401:
		return "Tidak diautentikasi"
	case 403:
		return "Ditolak"
	case 404:
		return "Tidak ditemukan"
	case 409:
		return "Bentrok"
	case 429:
		return "Terlalu banyak permintaan"
	default:
		return "Kesalahan"
	}
}

// writeProblem menulis domain error sebagai problem+json.
func writeProblem(w http.ResponseWriter, err error, requestID string) {
	var de *domain.Error
	if !errors.As(err, &de) {
		de = domain.Internal("Terjadi kesalahan pada sistem")
	}
	status := de.Status
	if status == 0 {
		status = 500
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{
		Type:      "about:blank",
		Status:    status,
		Title:     titleDefault(status),
		Code:      de.Code,
		Details:   de.Details,
		RequestID: requestID,
	})
}

// writeRateLimited menulis error 429.
func writeRateLimited(w http.ResponseWriter, retryAfter int, requestID string) {
	if retryAfter > 0 {
		w.Header().Set("Retry-After", itoa(retryAfter))
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(problem{
		Status:    http.StatusTooManyRequests,
		Title:     "Terlalu banyak permintaan",
		Code:      domain.CodeRateLimited,
		RequestID: requestID,
	})
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	buf := [20]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// decodeBody membaca dan memvalidasi body JSON tunggal (strict).
func decodeBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if maxBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return domain.ValidationError("Ukuran permintaan terlalu besar", nil)
		}
		return domain.ValidationError("Format permintaan tidak valid", nil)
	}
	// tolak trailing data
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return domain.ValidationError("Terdapat data tambahan dalam permintaan", nil)
	}
	return nil
}

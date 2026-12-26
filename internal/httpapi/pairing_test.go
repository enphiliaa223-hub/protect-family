package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"familycontrol/internal/authz"
)

// Test ini menutup matriks keamanan pairing & enrollment (pairing.md,
// device-lifecycle.md §4, security.md §9):
//
//	1. pairing valid -> device PENDING (belum TRUSTED)
//	2. kode expired ditolak
//	3. kode hanya bisa dipakai sekali (replay)
//	4. kode invalid ditolak tanpa membocorkan info
//	5. kode family lain tidak bisa dipakai (cross-family)
//	6. approve/reject tanpa permission ditolak
//	7. redeem bersamaan hanya satu yang menang
//	8. abuse kode di-rate-limit
//	9. percobaan gagal berulang mengunci sesi (lockout)
//	10. PENDING -> TRUSTED hanya oleh guard berizin
//	11. PENDING -> REJECTED membuang credential
//	12. transisi tidak valid ditolak
//	13. REVOKED terminal: tidak bisa kembali TRUSTED
//	14. device UNKNOWN (manual) tidak bisa di-approve tanpa pairing

// ---------------------------------------------------------------------------
// helper
// ---------------------------------------------------------------------------

type pairFixture struct {
	// base dipakai helper yang butuh URL tanpa client (mis. enrollQR).
	base      string
	owner     *client
	guardian  *client
	outsider  *client // anggota family LAIN
	familyID  string
	otherFam  string
	limit     int
	windowDur time.Duration
}

// testPubKey menghasilkan public key Ed25519 dalam format PEM, seperti yang
// akan dikirim agent nyata.
func testPubKeyPEM(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type pairingCreated struct {
	Session struct {
		PairingID string    `json:"pairing_id"`
		FamilyID  string    `json:"family_id"`
		Status    string    `json:"status"`
		ExpiresAt time.Time `json:"expires_at"`
		MaxUses   int       `json:"max_uses"`
	} `json:"session"`
	QRPayload    string `json:"qr_payload"`
	FallbackCode string `json:"fallback_code"`
}

type enrollResp struct {
	Device struct {
		DeviceID    string `json:"device_id"`
		FamilyID    string `json:"family_id"`
		Name        string `json:"name"`
		TrustStatus string `json:"trust_status"`
	} `json:"device"`
	CredentialID string `json:"credential_id"`
	Fingerprint  string `json:"fingerprint"`
	PairingID    string `json:"pairing_id"`
}

type deviceResp struct {
	DeviceID    string `json:"device_id"`
	FamilyID    string `json:"family_id"`
	Name        string `json:"name"`
	TrustStatus string `json:"trust_status"`
}

// createPairing meminta sesi pairing baru sebagai owner.
func (f *pairFixture) createPairing(t *testing.T, c *client) pairingCreated {
	t.Helper()
	status, body, _ := c.do(http.MethodPost, "/api/v1/family/"+f.familyID+"/pairing-sessions",
		map[string]any{}, nil)
	c.mustStatus(status, http.StatusCreated, body, "create pairing")
	var pc pairingCreated
	if err := json.Unmarshal(body, &pc); err != nil {
		t.Fatalf("unmarshal pairing: %v (%s)", err, body)
	}
	if pc.QRPayload == "" || pc.FallbackCode == "" || pc.Session.PairingID == "" {
		t.Fatalf("pairing tidak lengkap: %s", body)
	}
	return pc
}

// enrollQR menukar payload QR (jalur mesin).
func enrollQR(t *testing.T, base, qrPayload, familyID, name, pubKey string) (int, []byte) {
	t.Helper()
	c := &client{t: t, base: base}
	status, body, _ := c.do(http.MethodPost, "/api/v1/bootstrap/enroll", map[string]any{
		"qr_payload":     qrPayload,
		"device_name":    name,
		"platform":       "ANDROID",
		"os_version":     "14",
		"agent_version":  "0.1.0",
		"model":          "Pixel Test",
		"public_key_pem": pubKey,
		"family_id":      familyID,
	}, nil)
	return status, body
}

// enrollCode menukar kode fallback 8 digit (jalur manusia).
func enrollCode(t *testing.T, base, familyID, code, name, pubKey string) (int, []byte) {
	t.Helper()
	c := &client{t: t, base: base}
	status, body, _ := c.do(http.MethodPost, "/api/v1/bootstrap/enroll", map[string]any{
		"family_id":      familyID,
		"code":           code,
		"device_name":    name,
		"platform":       "ANDROID",
		"os_version":     "14",
		"agent_version":  "0.1.0",
		"model":          "Pixel Test",
		"public_key_pem": pubKey,
	}, nil)
	return status, body
}

func decodeEnroll(t *testing.T, body []byte) enrollResp {
	t.Helper()
	var e enrollResp
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("unmarshal enroll: %v (%s)", err, body)
	}
	return e
}

func decodeDevice(t *testing.T, body []byte) deviceResp {
	t.Helper()
	var d deviceResp
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatalf("unmarshal device: %v (%s)", err, body)
	}
	return d
}

// newPairFixture menyiapkan owner, guardian, dan outsider (family lain).
func newPairFixture(t *testing.T, redeemLimit, createLimit int, window time.Duration) (*pairFixture, string) {
	t.Helper()
	ts := newTestServerWithPairingLimits(t, redeemLimit, createLimit, window)
	base := ts.URL

	f := &pairFixture{}
	f.base = base
	f.owner = &client{t: t, base: base}
	f.owner.registerTok(nextEmail("pair-owner"))
	f.guardian = &client{t: t, base: base}
	f.guardian.registerTok(nextEmail("pair-guardian"))
	f.outsider = &client{t: t, base: base}
	f.outsider.registerTok(nextEmail("pair-outsider"))

	var fam struct {
		FamilyID string `json:"family_id"`
	}
	status, body, _ := f.owner.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "Keluarga Pairing"}, nil)
	f.owner.mustStatus(status, http.StatusCreated, body, "create family")
	if err := json.Unmarshal(body, &fam); err != nil || fam.FamilyID == "" {
		t.Fatalf("family: %s", body)
	}
	f.familyID = fam.FamilyID

	// guardian bergabung ke family
	inviteAndAccept(t, f.owner, f.guardian, f.familyID, authz.RoleGuardian, "")

	// outsider memiliki family sendiri untuk uji isolasi lintas family
	var fam2 struct {
		FamilyID string `json:"family_id"`
	}
	f.outsider.tok = ""
	f.outsider.registerTok(nextEmail("pair-outsider2"))
	status, body, _ = f.outsider.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "Keluarga Lain"}, nil)
	f.outsider.mustStatus(status, http.StatusCreated, body, "create family2")
	if err := json.Unmarshal(body, &fam2); err != nil || fam2.FamilyID == "" {
		t.Fatalf("family2: %s", body)
	}
	f.otherFam = fam2.FamilyID

	t.Cleanup(ts.Close)
	return f, base
}

// inviteAndAccept Mahmud guardian sebagai anggota family.
func inviteAndAccept(t *testing.T, owner, invitee *client, familyID, role, ageBand string) {
	t.Helper()
	type inviteResp struct {
		Token string `json:"token"`
	}
	// cari email invitee dari /me
	status, body, _ := invitee.do(http.MethodGet, "/api/v1/me", nil, nil)
	invitee.mustStatus(status, http.StatusOK, body, "me invitee")
	var me struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body, &me); err != nil || me.User.Email == "" {
		t.Fatalf("me invitee: %s", body)
	}
	status, body, _ = owner.do(http.MethodPost, "/api/v1/family/"+familyID+"/invitations",
		map[string]string{"email": me.User.Email, "role": role}, nil)
	owner.mustStatus(status, http.StatusCreated, body, "invite")
	var ir inviteResp
	if err := json.Unmarshal(body, &ir); err != nil || ir.Token == "" {
		t.Fatalf("invite: %s", body)
	}
	payload := map[string]string{"token": ir.Token}
	if ageBand != "" {
		payload["age_band"] = ageBand
	}
	status, body, _ = invitee.do(http.MethodPost, "/api/v1/invitations/accept", payload, nil)
	invitee.mustStatus(status, http.StatusOK, body, "accept invite")
}

// ---------------------------------------------------------------------------
// 1. happy path: kode valid -> PENDING, code hanya tersedia sekali
// ---------------------------------------------------------------------------

func TestPairingValidMembuatDevicePending(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)

	pc := f.createPairing(t, f.owner)
	if pc.Session.MaxUses != 1 {
		t.Fatalf("max_uses = %d, pairing harus one-time (1)", pc.Session.MaxUses)
	}
	if pc.Session.Status != "PENDING" {
		t.Fatalf("status sesi = %q, ingin PENDING", pc.Session.Status)
	}
	// fallback code harus tepat 8 digit
	if len(pc.FallbackCode) != 8 {
		t.Fatalf("fallback code = %q, ingin 8 digit", pc.FallbackCode)
	}

	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Budi", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll QR: status=%d body=%s", status, body)
	}
	e := decodeEnroll(t, body)
	if e.Device.TrustStatus != "PENDING" {
		t.Fatalf("trust setelah redeem = %q, ingin PENDING (belum TRUSTED)", e.Device.TrustStatus)
	}
	if e.Device.FamilyID != f.familyID {
		t.Fatalf("device masuk family salah: %s != %s", e.Device.FamilyID, f.familyID)
	}

	// Step 4: credential TIDAK terbit saat redeem. Public key baru berstatus
	// staging; credential baru ada setelah authorized approval. Kalau device
	// ditolak approve, tidak ada credential aktif yang pernah ada.
	if e.CredentialID != "" {
		t.Fatal("credential tidak boleh terbit saat redeem (harus setelah approval)")
	}
	var credCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1`,
		e.Device.DeviceID).Scan(&credCount); err != nil {
		t.Fatalf("query credential: %v", err)
	}
	if credCount != 0 {
		t.Fatalf("device PENDING punya %d credential, ingin 0", credCount)
	}
	// Tapi public key-nya harus tersimpan sebagai staging, supaya approval
	// punya key untuk diterbitkan.
	var stagedFingerprint string
	if err := testPool.QueryRow(t.Context(),
		`SELECT fingerprint FROM device_enrollment_keys WHERE device_id = $1`,
		e.Device.DeviceID).Scan(&stagedFingerprint); err != nil {
		t.Fatalf("public key tidak disimpan sebagai staging: %v", err)
	}
	if stagedFingerprint != e.Fingerprint {
		t.Fatalf("fingerprint staging = %q, ingin %q", stagedFingerprint, e.Fingerprint)
	}

	// device belum boleh trusted: hanya dengan approve guard
	dp := "/api/v1/family/" + f.familyID + "/devices/" + e.Device.DeviceID
	status, body, _ = f.guardian.do(http.MethodGet, dp, nil, nil)
	f.guardian.mustStatus(status, http.StatusOK, body, "get device")
	if got := decodeDevice(t, body).TrustStatus; got != "PENDING" {
		t.Fatalf("device masih %q sebelum approve", got)
	}

	// Approve: credential terbit di saat yang sama dengan TRUSTED, dan staging
	// dibuang supaya key yang sama tidak bisa dipakai lagi.
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	f.guardian.mustStatus(status, http.StatusOK, body, "approve")
	if got := decodeDevice(t, body).TrustStatus; got != "TRUSTED" {
		t.Fatalf("trust setelah approve = %q, ingin TRUSTED", got)
	}
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials
		  WHERE device_id = $1 AND status = 'ACTIVE' AND rotated_from_credential_id IS NULL`,
		e.Device.DeviceID).Scan(&credCount); err != nil {
		t.Fatalf("query credential: %v", err)
	}
	if credCount != 1 {
		t.Fatalf("credential ACTIVE setelah approve = %d, ingin 1", credCount)
	}
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_enrollment_keys WHERE device_id = $1`,
		e.Device.DeviceID).Scan(&credCount); err != nil {
		t.Fatalf("query staging: %v", err)
	}
	if credCount != 0 {
		t.Fatal("public key staging harus dibuang setelah jadi credential")
	}
}

// ---------------------------------------------------------------------------
// 2. kode expired ditolak dengan kode error stabil
// ---------------------------------------------------------------------------

func TestPairingExpiredDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	// memaksa kedaluwarsa langsung di DB agar tidak menunggu TTL
	if _, err := testPool.Exec(t.Context(), `UPDATE pairing_sessions
		SET expires_at = now() - interval '1 minute' WHERE pairing_id = $1`, pc.Session.PairingID); err != nil {
		t.Fatalf("force expire: %v", err)
	}

	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Kuno", testPubKeyPEM(t))
	if status != http.StatusGone && status != http.StatusConflict {
		t.Fatalf("expired: status=%d body=%s", status, body)
	}
	if code := problemCode(t, body); code != "PAIRING_EXPIRED" {
		t.Fatalf("kode error = %q, ingin PAIRING_EXPIRED", code)
	}
}

// ---------------------------------------------------------------------------
// 3. replay: kode hanya bisa dipakai sekali
// ---------------------------------------------------------------------------

func TestPairingReplayDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Satu", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("redeem pertama: status=%d body=%s", status, body)
	}

	// kode yang sama, kunci berbeda, dicoba lagi
	status, body = enrollQR(t, base, pc.QRPayload, f.familyID, "HP Dua", testPubKeyPEM(t))
	if status != http.StatusConflict {
		t.Fatalf("replay harus 409, dapat status=%d body=%s", status, body)
	}
	if code := problemCode(t, body); code != "PAIRING_ALREADY_USED" {
		t.Fatalf("kode error = %q, ingin PAIRING_ALREADY_USED", code)
	}
}

// ---------------------------------------------------------------------------
// 4. kode invalid / QR rusak ditolak
// ---------------------------------------------------------------------------

func TestPairingKodeInvalidDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)

	// kode fallback 8 digit yang tidak pernah dibuat
	status, body := enrollCode(t, base, f.familyID, "00000000", "HP X", testPubKeyPEM(t))
	if status != http.StatusNotFound {
		t.Fatalf("kode salah harus 404, dapat status=%d body=%s", status, body)
	}
	// QR dengan prefix benar tapi pairing_id acak
	bogusQR := "fcp-pair:v1:00000000-0000-4000-8000-000000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	status, body = enrollQR(t, base, bogusQR, f.familyID, "HP Y", testPubKeyPEM(t))
	if status != http.StatusNotFound {
		t.Fatalf("QR pairing_id tak dikenal harus 404, dapat status=%d body=%s", status, body)
	}
	// QR rusak total
	status, body = enrollQR(t, base, "bukan-qr", f.familyID, "HP Z", testPubKeyPEM(t))
	if status != http.StatusNotFound {
		t.Fatalf("QR rusak harus 404, dapat status=%d body=%s", status, body)
	}
}

// ---------------------------------------------------------------------------
// 5. isolasi lintas family: kode family A tidak bisa dipakai lewat family B
// ---------------------------------------------------------------------------

func TestPairingCrossFamilyDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	// fallback code milik family A, tapi dicoba dengan family_id B
	status, body := enrollCode(t, base, f.otherFam, pc.FallbackCode, "HP Cross", testPubKeyPEM(t))
	if status != http.StatusNotFound {
		t.Fatalf("kode family lain harus 404, dapat status=%d body=%s", status, body)
	}

	// QR payload sendiri sudah membawa family A; device harus masuk ke A
	status, body = enrollQR(t, base, pc.QRPayload, f.familyID, "HP Asli", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll asli: status=%d body=%s", status, body)
	}
	if got := decodeEnroll(t, body).Device.FamilyID; got != f.familyID {
		t.Fatalf("device masuk family %s, ingin %s", got, f.familyID)
	}
}

// ---------------------------------------------------------------------------
// 6. approve/reject tanpa permission ditolak (outsider & non-member)
// ---------------------------------------------------------------------------

func TestApproveRejectTanpaPermissionDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Approve", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	devID := decodeEnroll(t, body).Device.DeviceID
	dp := "/api/v1/family/" + f.familyID + "/devices/" + devID

	// outsider (family lain) tidak boleh approve/reject
	status, body, _ = f.outsider.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusNotFound && status != http.StatusForbidden {
		t.Fatalf("outsider approve harus 403/404, dapat %d body=%s", status, body)
	}
	status, body, _ = f.outsider.do(http.MethodPost, dp+"/reject",
		map[string]string{"reason": "nggak"}, nil)
	if status != http.StatusNotFound && status != http.StatusForbidden {
		t.Fatalf("outsider reject harus 403/404, dapat %d body=%s", status, body)
	}

	// owner (berizin) boleh approve
	status, body, _ = f.owner.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusOK {
		t.Fatalf("owner approve: status=%d body=%s", status, body)
	}
	if got := decodeDevice(t, body).TrustStatus; got != "TRUSTED" {
		t.Fatalf("trust setelah approve = %q, ingin TRUSTED", got)
	}
}

// ---------------------------------------------------------------------------
// 7. redeem bersamaan: hanya satu yang menang (row lock)
// ---------------------------------------------------------------------------

func TestPairingConcurrentRedeemSatuMenang(t *testing.T) {
	f, base := newPairFixture(t, 500, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	const n = 8
	var wg sync.WaitGroup
	results := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// kunci berbeda tiap goroutine agar tidak kena duplicate-fingerprint;
			// yang diuji adalah agent berbeda competing atas kode yang sama
			status, _ := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Race", testPubKeyPEM(t))
			results[i] = status
		}(i)
	}
	wg.Wait()

	created := 0
	for i, st := range results {
		if st == http.StatusCreated {
			created++
		} else if st != http.StatusConflict && st != http.StatusNotFound {
			t.Fatalf("goroutine %d dapat status tak terduga %d", i, st)
		}
	}
	if created != 1 {
		t.Fatalf("harus tepat 1 redeem berhasil, dapat %d (kode one-time bocor)", created)
	}
}

// ---------------------------------------------------------------------------
// 8. abuse kode fallback di-rate-limit per-IP
// ---------------------------------------------------------------------------

func TestPairingRedeemRateLimit(t *testing.T) {
	// limit kecil supaya rate-limit aktif dalam test
	ts := newTestServerWithPairingLimits(t, 3, 50, time.Minute)
	defer ts.Close()
	c := &client{t: t, base: ts.URL}

	for i := 0; i < 3; i++ {
		status, _, _ := c.do(http.MethodPost, "/api/v1/bootstrap/enroll", map[string]any{
			"family_id":      "00000000-0000-4000-8000-000000000001",
			"code":           "00000000",
			"device_name":    "HP Flood",
			"platform":       "ANDROID",
			"public_key_pem": testPubKeyPEM(t),
		}, nil)
		if status == http.StatusTooManyRequests {
			t.Fatalf("request %d kena rate limit sebelum batas", i)
		}
	}
	// request ke-4 harus kena rate limit
	status, body, _ := c.do(http.MethodPost, "/api/v1/bootstrap/enroll", map[string]any{
		"family_id":      "00000000-0000-4000-8000-000000000001",
		"code":           "00000000",
		"device_name":    "HP Flood",
		"platform":       "ANDROID",
		"public_key_pem": testPubKeyPEM(t),
	}, nil)
	if status != http.StatusTooManyRequests {
		t.Fatalf("rate limit tidak aktif: status=%d body=%s", status, body)
	}
}

// ---------------------------------------------------------------------------
// 9. lockout: sesi yang sudah teridentifikasi langsung dicabut setelah ambang
//    percobaan gagal terlampaui
//
// Catatan desain: lockout per-sesi hanya bisa bekerja bila sesi TERIDENTIFIKASI.
// Jalur QR mengidentifikasi sesi lewat pairing_id, sehingga token yang salah
// dapat diatribusikan ke sesi itu dan penghitung naik. Jalur kode fallback 8
// digit tidak punya baris yang bisa dikunci saat tebakan meleset (tidak ada
// baris yang cocok), jadi tidak ada counter yang bisa naik tanpa membuka vektor
// DoS: penyerang bisa sengaja menebak salah untuk membatalkan pairing milik
// korban. Untuk jalur tebakan kode, batas online adalah rate limit per-IP
// (diuji terpisah di TestPairingRedeemRateLimit), bukan lockout per-sesi.
// ---------------------------------------------------------------------------

func TestPairingLockoutSesiSaatTokenSalah(t *testing.T) {
	f, base := newPairFixture(t, 500, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	// pairing_id benar, token salah -> percobaan bisa diatribusikan ke sesi ini
	badTokenQR := "fcp-pair:v1:" + pc.Session.PairingID + ":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for i := 0; i < 5; i++ {
		status, _ := enrollQR(t, base, badTokenQR, f.familyID, "HP Tebak", testPubKeyPEM(t))
		if status == http.StatusCreated {
			t.Fatalf("token salah berhasil menebus sesi pada percobaan %d", i+1)
		}
	}

	var dbStatus string
	var attempts int
	if err := testPool.QueryRow(t.Context(), `SELECT status, redeem_attempts
		FROM pairing_sessions WHERE pairing_id = $1`, pc.Session.PairingID).
		Scan(&dbStatus, &attempts); err != nil {
		t.Fatalf("query sesi: %v", err)
	}
	if dbStatus != "REVOKED" {
		t.Fatalf("sesi setelah %d percobaan gagal = %q, ingin REVOKED", attempts, dbStatus)
	}
	if attempts < 5 {
		t.Fatalf("redeem_attempts = %d, ingin >= 5", attempts)
	}

	// token yang benar pun tidak boleh dipakai setelah lockout
	status, _ := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Benar", testPubKeyPEM(t))
	if status == http.StatusCreated {
		t.Fatal("kode benar tidak boleh dipakai setelah lockout")
	}
	if status != http.StatusConflict {
		t.Fatalf("setelah lockout harus 409, dapat %d", status)
	}
}

// ---------------------------------------------------------------------------
// 10. PENDING -> REJECTED membuang credential
// ---------------------------------------------------------------------------

func TestPairingRejectTidakMenerbitkanCredential(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Reject", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	e := decodeEnroll(t, body)
	dp := "/api/v1/family/" + f.familyID + "/devices/" + e.Device.DeviceID

	// reject wajib reason
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/reject", map[string]string{}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("reject tanpa reason harus 400, dapat %d body=%s", status, body)
	}

	status, body, _ = f.guardian.do(http.MethodPost, dp+"/reject",
		map[string]string{"reason": "perangkat tidak dikenali"}, nil)
	if status != http.StatusOK {
		t.Fatalf("reject: status=%d body=%s", status, body)
	}
	if got := decodeDevice(t, body).TrustStatus; got != "REJECTED" {
		t.Fatalf("trust setelah reject = %q, ingin REJECTED", got)
	}

	// Device PENDING tidak pernah punya credential, jadi tidak ada credential
	// untuk dicabut. Yang harus hilang adalah public key staging-nya: key itu
	// tidak akan pernah jadi credential dan tidak boleh menggantung.
	var credCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1`,
		e.Device.DeviceID).Scan(&credCount); err != nil {
		t.Fatalf("query credential: %v", err)
	}
	if credCount != 0 {
		t.Fatalf("device REJECTED punya %d credential, ingin 0 (tidak pernah terbit)", credCount)
	}
	var stagedCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_enrollment_keys WHERE device_id = $1`,
		e.Device.DeviceID).Scan(&stagedCount); err != nil {
		t.Fatalf("query staging: %v", err)
	}
	if stagedCount != 0 {
		t.Fatal("public key staging tidak dibuang saat device di-REJECTED")
	}
}

// ---------------------------------------------------------------------------
// 11. transisi tidak valid ditolak
// ---------------------------------------------------------------------------

func TestTransisiTidakValidDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Trans", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	dp := "/api/v1/family/" + f.familyID + "/devices/" + decodeEnroll(t, body).Device.DeviceID

	// approve (PENDING -> TRUSTED)
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusOK {
		t.Fatalf("approve pertama: status=%d body=%s", status, body)
	}
	// approve kedua (TRUSTED -> TRUSTED) tidak valid
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusConflict {
		t.Fatalf("approve kedua harus 409, dapat %d body=%s", status, body)
	}
	// reject dari TRUSTED (hanya PENDING yang bisa di-reject) tidak valid
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/reject",
		map[string]string{"reason": "terlambat"}, nil)
	if status != http.StatusConflict {
		t.Fatalf("reject dari TRUSTED harus 409, dapat %d body=%s", status, body)
	}
}

// ---------------------------------------------------------------------------
// 12. REVOKED terminal: tidak bisa kembali TRUSTED
// ---------------------------------------------------------------------------

func TestDeviceRevokedTidakBisaDiTrustUlang(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Revoke", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	dp := "/api/v1/family/" + f.familyID + "/devices/" + decodeEnroll(t, body).Device.DeviceID
	deviceID := decodeEnroll(t, body).Device.DeviceID

	// approve dulu supaya punya credential, lalu suspend, lalu revoke
	f.guardian.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)

	// revoke
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/revoke",
		map[string]string{"reason": "dicuri"}, nil)
	if status != http.StatusNoContent {
		t.Fatalf("revoke: status=%d body=%s", status, body)
	}

	// Credential milik device yang di-REVOKE ikut dicabut. Device REVOKED +
	// credential REVOKED adalah terminal: satu-satunya jalan kembali adalah
	// enrollment ulang dengan kode pairing baru.
	var credStatus string
	if err := testPool.QueryRow(t.Context(),
		`SELECT status FROM device_credentials WHERE device_id = $1`, deviceID).Scan(&credStatus); err != nil {
		t.Fatalf("query credential: %v", err)
	}
	if credStatus != "REVOKED" {
		t.Fatalf("status credential setelah device REVOKED = %q, ingin REVOKED", credStatus)
	}
	var revokedBy *string
	if err := testPool.QueryRow(t.Context(),
		`SELECT revoked_by FROM device_credentials WHERE device_id = $1`, deviceID).Scan(&revokedBy); err != nil {
		t.Fatalf("query revoked_by: %v", err)
	}
	if revokedBy == nil {
		t.Fatal("revoked_by harus mencatat siapa yang mencabut")
	}

	// setelah revoke tidak boleh kembali trusted
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusConflict {
		t.Fatalf("approve setelah REVOKED harus 409, dapat %d body=%s", status, body)
	}
	// unsuspend juga harus ditolak
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/unsuspend", map[string]any{}, nil)
	if status != http.StatusConflict {
		t.Fatalf("unsuspend setelah REVOKED harus 409, dapat %d body=%s", status, body)
	}
}

// ---------------------------------------------------------------------------
// 13. device UNKNOWN (manual, tanpa pairing) tidak bisa di-approve
// ---------------------------------------------------------------------------

func TestDeviceManualUnknownTakBisaDiApprove(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)

	// device manual: UNKNOWN tanpa pairing
	status, body, _ := f.owner.do(http.MethodPost, "/api/v1/family/"+f.familyID+"/devices",
		map[string]string{"name": "HP Manual", "platform": "ANDROID"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("register manual: status=%d body=%s", status, body)
	}
	dev := decodeDevice(t, body)
	if dev.TrustStatus != "UNKNOWN" {
		t.Fatalf("device manual = %q, ingin UNKNOWN", dev.TrustStatus)
	}

	// UNKNOWN -> TRUSTED harus ditolak: hanya PENDING (dari pairing) yang bisa
	dp := "/api/v1/family/" + f.familyID + "/devices/" + dev.DeviceID
	status, body, _ = f.owner.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusConflict {
		t.Fatalf("approve device UNKNOWN harus 409, dapat %d body=%s", status, body)
	}
}

// ---------------------------------------------------------------------------
// 14. revoking pairing session sebelum dipakai
// ---------------------------------------------------------------------------

func TestPairingRevokeSebelumDipakai(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	// owner revoke sesi
	status, body, _ := f.owner.do(http.MethodPost,
		"/api/v1/family/"+f.familyID+"/pairing-sessions/"+pc.Session.PairingID+"/revoke",
		map[string]string{"reason": "batal"}, nil)
	if status != http.StatusNoContent {
		t.Fatalf("revoke pairing: status=%d body=%s", status, body)
	}

	// kode yang tadinya valid harus ditolak
	status, body = enrollQR(t, base, pc.QRPayload, f.familyID, "HP Telat", testPubKeyPEM(t))
	if status == http.StatusCreated {
		t.Fatal("kode setelah revoke tidak boleh dipakai")
	}
	if code := problemCode(t, body); code != "PAIRING_REVOKED" && code != "PAIRING_NOT_FOUND" {
		t.Fatalf("kode error setelah revoke = %q", code)
	}
}

// ---------------------------------------------------------------------------
// 15. pairing list tidak pernah membocorkan hash
// ---------------------------------------------------------------------------

func TestPairingListTidakBocorkanHash(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	f.createPairing(t, f.owner)

	status, body, _ := f.owner.do(http.MethodGet,
		"/api/v1/family/"+f.familyID+"/pairing-sessions", nil, nil)
	f.owner.mustStatus(status, http.StatusOK, body, "list pairing")

	// tidak boleh ada code_hash / fallback_code_hash / raw code di respons
	lower := string(body)
	for _, forbidden := range []string{"code_hash", "fallback_code_hash", "fallback_code", "qr_payload"} {
		if containsFold(lower, forbidden) {
			t.Fatalf("respons list pairing membocorkan %q: %s", forbidden, body)
		}
	}
}

func containsFold(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexFold(haystack, needle) >= 0
}

func indexFold(haystack, needle string) int {
	h := []rune(haystack)
	n := []rune(needle)
	for i := 0; i+len(n) <= len(h); i++ {
		match := true
		for j := range n {
			a, b := h[i+j], n[j]
			if a >= 'A' && a <= 'Z' {
				a += 32
			}
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// 16. suspended member tidak bisa membuat pairing
// ---------------------------------------------------------------------------

func TestPairingDitolakUntukAnggotaNonAktif(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)

	// non-aktifkan guardian langsung di DB
	var guardianUserID string
	if err := testPool.QueryRow(t.Context(),
		`SELECT u.user_id FROM users u JOIN family_members fm ON fm.user_id = u.user_id
		 WHERE fm.family_id = $1 AND fm.role_key = $2`,
		f.familyID, authz.RoleGuardian).Scan(&guardianUserID); err != nil {
		t.Fatalf("cari guardian: %v", err)
	}
	if _, err := testPool.Exec(t.Context(),
		`UPDATE users SET status = 'SUSPENDED' WHERE user_id = $1`, guardianUserID); err != nil {
		t.Fatalf("suspend guardian: %v", err)
	}

	// guardian sekarang harus ditolak (403)
	status, body, _ := f.guardian.do(http.MethodPost,
		"/api/v1/family/"+f.familyID+"/pairing-sessions", map[string]any{}, nil)
	if status != http.StatusForbidden && status != http.StatusUnauthorized {
		t.Fatalf("guardian suspended harus ditolak, dapat %d body=%s", status, body)
	}
}

// ---------------------------------------------------------------------------
// 18. anti-elevation: trust_status tidak boleh diubah lewat PATCH
//
// threat-model.md §5 kontrol 2: field klaim dari klien (role, permission,
// device_id, trust) selalu diperlakukan sebagai klaim, bukan fakta. UpdateInfo
// punya allowlist ketat, jadi PATCH dengan trust_status harus DITOLAK dan status
// device tidak boleh berubah sama sekali.
// ---------------------------------------------------------------------------

func TestTrustStatusTidakBisaDiElevationViaPatch(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Elevate", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	dp := "/api/v1/family/" + f.familyID + "/devices/" + decodeEnroll(t, body).Device.DeviceID

	// coba|elevation lewat PATCH
	status, body, _ = f.owner.do(http.MethodPatch, dp, map[string]any{
		"trust_status":      "TRUSTED",
		"connection_status": "ONLINE",
		"family_id":         f.otherFam,
		"device_id":         "00000000-0000-4000-8000-0000000000ff",
	}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("PATCH dengan field terlarang harus 400, dapat %d body=%s", status, body)
	}

	// pastikan status device tidak berubah sama sekali
	status, body, _ = f.owner.do(http.MethodGet, dp, nil, nil)
	f.owner.mustStatus(status, http.StatusOK, body, "get device setelah patch")
	if got := decodeDevice(t, body).TrustStatus; got != "PENDING" {
		t.Fatalf("trust berubah lewat patch: %q, ingin tetap PENDING", got)
	}
}

// ---------------------------------------------------------------------------
// 19. jejak audit tertulis dan TIDAK memuat secret
//
// threat-model.md §5 kontrol 7: log tidak berisi credential/token/OTP, dan §4
// Audit: append-only. Test ini memastikan event pairing terekam namun kode,
// token QR, maupun public key tidak pernah masuk audit.
// ---------------------------------------------------------------------------

func TestAuditPairingTidakBocorkanSecret(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pubKey := testPubKeyPEM(t)
	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Audit", pubKey)
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	e := decodeEnroll(t, body)
	f.guardian.do(http.MethodPost,
		"/api/v1/family/"+f.familyID+"/devices/"+e.Device.DeviceID+"/approve", map[string]any{}, nil)

	// kumpulkan seluruh baris audit untuk family ini
	rows, err := testPool.Query(t.Context(),
		`SELECT action, COALESCE(details::text, '') FROM audit_logs WHERE family_id = $1`, f.familyID)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer rows.Close()

	aksi := map[string]bool{}
	var gabung strings.Builder
	for rows.Next() {
		var a, det string
		if err := rows.Scan(&a, &det); err != nil {
			t.Fatal(err)
		}
		aksi[a] = true
		gabung.WriteString(a)
		gabung.WriteString(det)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// seluruh event penting harus terekam
	for _, wajib := range []string{
		"pairing.create", "pairing.redeem", "device.enroll",
		"device.approve", "device.credential.issue",
	} {
		if !aksi[wajib] {
			t.Fatalf("event audit %q tidak ditemukan; yang ada: %v", wajib, aksi)
		}
	}

	// tidak boleh ada secret di audit
	all := gabung.String()
	qrToken := strings.TrimPrefix(pc.QRPayload, "fcp-pair:v1:"+pc.Session.PairingID+":")
	forbidden := map[string]string{
		"fallback code": pc.FallbackCode,
		"qr token":      qrToken,
		"public key":    pubKey,
		"fingerprint":   e.Fingerprint,
	}
	for nama, nilai := range forbidden {
		if nilai != "" && strings.Contains(all, nilai) {
			t.Fatalf("audit membocorkan %s", nama)
		}
	}
	if strings.Contains(all, "BEGIN PUBLIC KEY") {
		t.Fatal("audit memuat public key device")
	}
}

func TestDuplicateFingerprintDitolak(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pubKey := testPubKeyPEM(t)

	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Clone", pubKey)
	if status != http.StatusCreated {
		t.Fatalf("enroll pertama: status=%d body=%s", status, body)
	}

	// pairing baru, tapi kunci yang sama
	pc2 := f.createPairing(t, f.owner)
	status, body = enrollQR(t, base, pc2.QRPayload, f.familyID, "HP Clone 2", pubKey)
	if status != http.StatusConflict {
		t.Fatalf("kunci sama harus 409, dapat %d body=%s", status, body)
	}
	if code := problemCode(t, body); code != "DEVICE_ALREADY_ENROLLED" {
		t.Fatalf("kode error = %q, ingin DEVICE_ALREADY_ENROLLED", code)
	}
}

// TestStagingKeyKadaluarsaTidakMembekukanFingerprint mengunci bahwa TTL staging
// key (0007) benar-benar membuang barisnya, bukan hanya membuatnya tidak
// terbaca.
//
// Tanpa pembersihan, UNIQUE index pada fingerprint akan memblokir enrollment
// ulang dengan key yang sama secara permanen: device PENDING yang tidak pernah
// disetujui tidak punya jalur DELETE lain selain approval atau REJECTED, dan
// keduanya tidak terjadi kalau guardian tidak pernah membuka enrollments.
// Ini bentuk denial-of-service yang bisa dipicu siapa saja yang bisa membuat
// pairing session.
func TestStagingKeyKadaluarsaTidakMembekukanFingerprint(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pubKey := testPubKeyPEM(t)

	pc := f.createPairing(t, f.owner)
	status, body := enrollQR(t, base, pc.QRPayload, f.familyID, "HP Expired", pubKey)
	if status != http.StatusCreated {
		t.Fatalf("enroll pertama: status=%d body=%s", status, body)
	}
	fingerprint := decodeEnroll(t, body).Fingerprint
	if fingerprint == "" {
		t.Fatal("enroll response tidak memuat fingerprint")
	}

	// Paksa TTL staging key habis, meniru device PENDING yang ditinggalkan.
	// Hanya baris milik test ini yang disentuh: skema test dipakai bersama
	// oleh test lain, jadi UPDATE global akan merusak test yang lain.
	if _, err := testPool.Exec(context.Background(),
		`UPDATE device_enrollment_keys SET expires_at = now() - interval '1 minute'
		 WHERE fingerprint = $1`, fingerprint,
	); err != nil {
		t.Fatalf("paksa kedaluwarsa: %v", err)
	}

	// Key yang sama harus bisa dipakai lagi: purge terjadi di jalur enroll.
	pc2 := f.createPairing(t, f.owner)
	status, body = enrollQR(t, base, pc2.QRPayload, f.familyID, "HP Expired Retry", pubKey)
	if status != http.StatusCreated {
		t.Fatalf("enroll ulang dengan key yang sama harus berhasil, dapat %d body=%s", status, body)
	}

	// Baris lama harus benar-benar hilang, bukan hanya digantikan. Kalau TTL
	// hanya "tidak terbaca" tanpa DELETE, jumlah baris untuk fingerprint ini
	// akan tetap 2 dan enrollment di atas akan ditolak UNIQUE.
	var staged int
	if err := testPool.QueryRow(context.Background(),
		`SELECT count(*) FROM device_enrollment_keys WHERE fingerprint = $1`,
		fingerprint).Scan(&staged); err != nil {
		t.Fatalf("hitung staging: %v", err)
	}
	if staged != 1 {
		t.Fatalf("baris staging untuk fingerprint ini = %d, ingin 1 (key lama harus terhapus)", staged)
	}
}

// ---------------------------------------------------------------------------
// 20. Attestation DITOLAK di endpoint enroll (keputusan E1)
// ---------------------------------------------------------------------------

// TestAttestationDitolakDiEndpointEnroll mengunci keputusan E1
// (open-decisions.md): endpoint enrollment TIDAK menerima field `attestation`.
// Field itu tidak diproses, tidak disimpan, dan tidak diverifikasi, jadi
// contract menolak request tersebut, bukan diam-diam mengabaikannya lalu
// memberi rasa aman semu kepada agent.
func TestAttestationDitolakDiEndpointEnroll(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)

	anon := &client{t: t, base: base}
	status, body, _ := anon.do(http.MethodPost, "/api/v1/bootstrap/enroll", map[string]any{
		"family_id":      f.familyID,
		"code":           pc.FallbackCode,
		"device_name":    "HP Attest",
		"platform":       "ANDROID",
		"os_version":     "14",
		"agent_version":  "0.1.0",
		"model":          "Pixel Test",
		"public_key_pem": testPubKeyPEM(t),
		"attestation":    `{"hardwareBacked":true,"verifiedBy":"agent"}`,
	}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("attestation harus ditolak 400, dapat %d body=%s", status, body)
	}

	// Request yang ditolak tidak boleh menyentuh state: pairing belum
	// terpakai dan kode masih bisa dipakai tanpa attestation.
	status, body = enrollCode(t, base, f.familyID, pc.FallbackCode,
		"HP Attest", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll tanpa attestation: status=%d body=%s", status, body)
	}
	if got := decodeEnroll(t, body).Device.TrustStatus; got != "PENDING" {
		t.Fatalf("trust = %q, ingin PENDING", got)
	}
}

// ---------------------------------------------------------------------------
// 21. Pemisahan permission: tidak ada approval path yang lebih lemah (E3)
// ---------------------------------------------------------------------------

// TestPemisahanPermissionTidakBisaDiBypass mengunci keputusan E3: approval
// hanya boleh lewat permission `pairing:approve`, dan tidak ada alternate path
// yang lebih lemah. ADULT_MEMBER dipilih sebagai actor uji karena ia MEMILIKI
// `device:control` dan `device:read`, tetapi TIDAK memiliki `device:pair`
// maupun `pairing:approve`. Kalau suatu saat approval path hanya dijaga
// `device:control`, test ini gagal.
func TestPemisahanPermissionTidakBisaDiBypass(t *testing.T) {
	f, base := newPairFixture(t, 50, 50, time.Minute)

	adult := &client{t: t, base: base}
	adult.registerTok(nextEmail("pair-adult"))
	inviteAndAccept(t, f.owner, adult, f.familyID, authz.RoleAdultMember, "")

	// ADULT_MEMBER tidak boleh membuat sesi pairing (butuh device:pair).
	status, body, _ := adult.do(http.MethodPost,
		"/api/v1/family/"+f.familyID+"/pairing-sessions", map[string]any{}, nil)
	if status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("ADULT_MEMBER create pairing harus 403/404, dapat %d body=%s", status, body)
	}

	pc := f.createPairing(t, f.owner)
	status, body = enrollQR(t, base, pc.QRPayload, f.familyID,
		"HP Dewasa", testPubKeyPEM(t))
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	devID := decodeEnroll(t, body).Device.DeviceID
	dp := "/api/v1/family/" + f.familyID + "/devices/" + devID

	// ADULT_MEMBER tidak boleh menyetujui, meski punya device:control.
	status, body, _ = adult.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("ADULT_MEMBER approve harus 403/404, dapat %d body=%s", status, body)
	}
	status, body, _ = adult.do(http.MethodPost, dp+"/reject",
		map[string]string{"reason": "sengaja"}, nil)
	if status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("ADULT_MEMBER reject harus 403/404, dapat %d body=%s", status, body)
	}
	status, body, _ = adult.do(http.MethodPost, dp+"/revoke",
		map[string]string{"reason": "sengaja"}, nil)
	if status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("ADULT_MEMBER revoke harus 403/404, dapat %d body=%s", status, body)
	}

	// Device harus tetap PENDING: tidak ada jalur yang berhasil membypass.
	status, body, _ = f.owner.do(http.MethodGet, dp, nil, nil)
	f.owner.mustStatus(status, http.StatusOK, body, "get device")
	if got := decodeDevice(t, body).TrustStatus; got != "PENDING" {
		t.Fatalf("trust = %q, harus tetap PENDING (tidak ada bypass)", got)
	}

	// Keputusan E3: owner BOLEH approve pairing yang ia buat sendiri. Yang
	// mengunci tetap permission server-side plus audit, bukan identitas.
	status, body, _ = f.owner.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	if status != http.StatusOK {
		t.Fatalf("owner approve pairing sendiri: status=%d body=%s", status, body)
	}
	if got := decodeDevice(t, body).TrustStatus; got != "TRUSTED" {
		t.Fatalf("trust setelah owner approve = %q, ingin TRUSTED", got)
	}
}

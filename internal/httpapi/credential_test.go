// credential_test.go — Security test credential lifecycle (Step 4).
//
// Cakupan test:
//
//	A. Rotasi credential: sukses, otorisasi, proof-of-possession, anti-replay,
//	   anti-clone, lineage beruntun, dan rotasi bersamaan.
//	B. Pencabutan credential: otorisasi, isolasi lintas family, dan pemisahan
//	   dari device trust.
//	C. Verifikasi autentikasi (Authenticate): signature, device binding, status
//	   credential, dan status trust device.
//	D. Tidak ada kebocoran secret ke response maupun audit.
//
// Operasi yang punya endpoint HTTP diuji lewat HTTP. Authenticate tidak punya
// endpoint (transport-nya Gateway, belum di-approve) sehingga dipanggil
// langsung ke service — persis seperti yang akan dipanggil Gateway nanti.
// Assertion terhadap state internal (status, lineage, not_after) memakai poked
// langsung ke database, karena state itu memang tidak boleh diekspos API.
package httpapi

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"familycontrol/internal/authz"
	"familycontrol/internal/device"
	"familycontrol/internal/device/credentialtest"
	"familycontrol/internal/domain"
)

// ---------------------------------------------------------------------------
// Fixture.
// ---------------------------------------------------------------------------

// enrolledDevice adalah device yang enrollment-nya sudah DISETUJUI: TRUSTED
// dengan credential ACTIVE, plus private key test untuk menandatangani.
type enrolledDevice struct {
	DeviceID     string
	CredentialID string
	PublicKeyPEM string
	PublicKey    ed25519.PublicKey
	PrivateKey   ed25519.PrivateKey
	Path         string
}

// enrollApproved menjalankan alur lengkap: buat pairing code, tebus, approve.
// Setelah helper ini selesai, device benar-benar siap dipakai.
func (f *pairFixture) enrollApproved(t *testing.T, name string) *enrolledDevice {
	t.Helper()
	pc := f.createPairing(t, f.owner)
	pub, priv, pemStr := credentialtest.KeyPair(t)

	status, body := enrollQR(t, f.base, pc.QRPayload, f.familyID, name, pemStr)
	if status != http.StatusCreated {
		t.Fatalf("enroll %s: status=%d body=%s", name, status, body)
	}
	if got := decodeEnroll(t, body).CredentialID; got != "" {
		t.Fatal("credential tidak boleh terbit saat redeem (harus setelah approval)")
	}
	deviceID := decodeEnroll(t, body).Device.DeviceID
	dp := "/api/v1/family/" + f.familyID + "/devices/" + deviceID
	status, body, _ = f.guardian.do(http.MethodPost, dp+"/approve", map[string]any{}, nil)
	f.guardian.mustStatus(status, http.StatusOK, body, "approve")

	return &enrolledDevice{
		DeviceID:     deviceID,
		CredentialID: mustActiveCredentialID(t, deviceID),
		PublicKeyPEM: pemStr,
		PublicKey:    pub,
		PrivateKey:   priv,
		Path:         dp,
	}
}

func mustActiveCredentialID(t *testing.T, deviceID string) string {
	t.Helper()
	var id string
	if err := testPool.QueryRow(t.Context(),
		`SELECT credential_id FROM device_credentials
		  WHERE device_id = $1 AND status = 'ACTIVE'`, deviceID).Scan(&id); err != nil {
		t.Fatalf("query credential aktif: %v", err)
	}
	return id
}

// credentialRow adalah proyeksi state credential untuk assertion.
type credentialRow struct {
	Status      string
	RotatedFrom *string
	RevokedBy   *string
	IssuedAt    time.Time
	NotAfter    *time.Time
	KeyID       string
	Fingerprint string
}

func readCredential(t *testing.T, id string) credentialRow {
	t.Helper()
	var c credentialRow
	if err := testPool.QueryRow(t.Context(), `
		SELECT status, rotated_from_credential_id, revoked_by, issued_at, not_after, key_id, fingerprint
		  FROM device_credentials WHERE credential_id = $1`, id).
		Scan(&c.Status, &c.RotatedFrom, &c.RevokedBy, &c.IssuedAt, &c.NotAfter, &c.KeyID, &c.Fingerprint); err != nil {
		t.Fatalf("query credential %s: %v", id, err)
	}
	return c
}

type rotateResp struct {
	DeviceID     string    `json:"device_id"`
	CredentialID string    `json:"credential_id"`
	RotatedFrom  string    `json:"rotated_from"`
	KeyID        string    `json:"key_id"`
	IssuedAt     time.Time `json:"issued_at"`
	NotAfter     time.Time `json:"not_after"`
	Status       string    `json:"status"`
}

type revokeResp struct {
	DeviceID           string   `json:"device_id"`
	RevokedCredentials []string `json:"revoked_credentials"`
	Count              int      `json:"count"`
}

// rotateBody membangun body rotasi dengan proof-of-possession yang SAH.
// issuedAt dan nonce bisa dikasih nilai lain supaya test bisa membuat proof
// replay, atau proof yang terikat ke device/waktu lain.
func rotateBody(t *testing.T, dev *enrolledDevice, newPubPEM string, newPriv ed25519.PrivateKey,
	issuedAt time.Time, nonce string) map[string]any {
	t.Helper()
	proof := credentialtest.Sign(t, newPriv, credentialtest.RotateProof(
		dev.DeviceID, newPubPEM, dev.CredentialID, issuedAt, nonce))
	return map[string]any{
		"new_public_key_pem":  newPubPEM,
		"proof_of_possession": proof,
		"nonce":               nonce,
		"issued_at":           issuedAt.UTC(),
	}
}

func (f *pairFixture) rotate(t *testing.T, c *client, dev *enrolledDevice, body map[string]any) (int, []byte) {
	t.Helper()
	status, respBody, _ := c.do(http.MethodPost, dev.Path+"/credentials/rotate", body, nil)
	return status, respBody
}

// rotateOK melakukan rotasi dan langsung menuntut status 201.
func (f *pairFixture) rotateOK(t *testing.T, c *client, dev *enrolledDevice,
	newPubPEM string, newPriv ed25519.PrivateKey) rotateResp {
	t.Helper()
	status, body := f.rotate(t, c, dev,
		rotateBody(t, dev, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t)))
	if status != http.StatusCreated {
		t.Fatalf("rotate: status=%d body=%s", status, body)
	}
	var rr rotateResp
	if err := json.Unmarshal(body, &rr); err != nil {
		t.Fatalf("unmarshal rotate: %v (%s)", err, body)
	}
	return rr
}

// deviceSvcForTest mengambil device.Service dari server test yang sedang jalan.
func deviceSvcForTest(t *testing.T) *device.Service {
	t.Helper()
	if testDeviceSvc == nil {
		t.Fatal("testDeviceSvc belum di-set; test harus lewat newTestServer/newPairFixture")
	}
	return testDeviceSvc
}

// deviceAuthRequest merakit input untuk device.Service.Authenticate.
func deviceAuthRequest(credID, deviceID string, msg []byte, sig string) device.AuthRequest {
	return device.AuthRequest{
		CredentialID: credID, DeviceID: deviceID, Message: msg, SignatureB64: sig,
	}
}

func deviceMeta() device.Meta { return device.Meta{} }

func readAuditDetails(t *testing.T, familyID, targetLike string) []string {
	t.Helper()
	rows, err := testPool.Query(t.Context(), `
		SELECT action || ' ' || coalesce(details::text, '')
		  FROM audit_logs
		 WHERE family_id = $1 AND (target_type LIKE $2 OR details::text LIKE $2)
		 ORDER BY seq`, familyID, "%"+targetLike+"%")
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("scan audit: %v", err)
		}
		out = append(out, s)
	}
	return out
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustNotContain(t *testing.T, haystack, needle, what string) {
	t.Helper()
	if needle == "" {
		return
	}
	if strings.Contains(haystack, needle) {
		shown := needle
		if len(shown) > 24 {
			shown = shown[:24] + "..."
		}
		t.Fatalf("%s: membocorkan %q", what, shown)
	}
}

// ===========================================================================
// A. ROTASI
// ===========================================================================

// TestRotateCredentialSuksesMenggantiKeyMaterial memeriksa seluruh efek rotasi:
// credential lama jadi ROTATED (bukan REVOKED), yang baru jadi ACTIVE dengan
// lineage benar, dan masa berlaku penuh 90 hari.
func TestRotateCredentialSuksesMenggantiKeyMaterial(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Rotasi")
	oldFP := readCredential(t, dev.CredentialID).Fingerprint

	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	rr := f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	if rr.DeviceID != dev.DeviceID {
		t.Fatalf("device_id salah: %s != %s", rr.DeviceID, dev.DeviceID)
	}
	if rr.RotatedFrom != dev.CredentialID {
		t.Fatalf("rotated_from = %q, ingin %q", rr.RotatedFrom, dev.CredentialID)
	}
	if rr.Status != "ACTIVE" {
		t.Fatalf("status credential baru = %q, ingin ACTIVE", rr.Status)
	}

	// Credential lama ROTATED, bukan REVOKED. Inilah pembeda antara "key diganti
	// sesuai prosedur" dan "credential dicabut karena penyalahgunaan".
	old := readCredential(t, dev.CredentialID)
	if old.Status != "ROTATED" {
		t.Fatalf("status credential lama = %q, ingin ROTATED (bukan REVOKED)", old.Status)
	}
	if old.RevokedBy != nil {
		t.Fatal("credential yang dirotasi bukan dicabut: revoked_by harus kosong")
	}

	newRow := readCredential(t, rr.CredentialID)
	if newRow.Status != "ACTIVE" {
		t.Fatalf("status credential baru = %q, ingin ACTIVE", newRow.Status)
	}
	if newRow.RotatedFrom == nil || *newRow.RotatedFrom != dev.CredentialID {
		t.Fatalf("lineage credential baru = %v, ingin %s", newRow.RotatedFrom, dev.CredentialID)
	}
	if newRow.Fingerprint == oldFP {
		t.Fatal("fingerprint credential baru harus berbeda dari yang lama")
	}

	// Masa berlaku PENUH 90 hari dari saat rotasi, dihitung dari jam server.
	want := rr.IssuedAt.Add(90 * 24 * time.Hour)
	if !rr.NotAfter.Equal(want) {
		t.Fatalf("not_after = %v, ingin %v (90 hari dari rotasi)", rr.NotAfter, want)
	}
	if rr.NotAfter.Location() != time.UTC {
		t.Fatalf("lokasi not_after = %v, ingin UTC", rr.NotAfter.Location())
	}
}

// TestRotasiTidakMemperpanjangCredentialLama: device yang online bukan alasan
// renew. Credential lama tidak boleh mendapat tambahan waktu, dan key baru
// mendapat masa berlaku penuh, bukan sisa waktu key lama.
func TestRotasiTidakMemperpanjangCredentialLama(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP NoRenew")

	// Majukan credential lama ke tanda tangan 10 hari sebelum habis.
	if _, err := testPool.Exec(t.Context(), `
		UPDATE device_credentials SET issued_at = now() - interval '80 days'
		 WHERE credential_id = $1`, dev.CredentialID); err != nil {
		t.Fatalf("majukan issued_at: %v", err)
	}
	before := readCredential(t, dev.CredentialID).NotAfter
	if before == nil {
		t.Fatal("not_after credential lama tidak boleh kosong")
	}

	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	rr := f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	after := readCredential(t, dev.CredentialID).NotAfter
	if after == nil || !before.Equal(*after) {
		t.Fatalf("not_after credential lama berubah: %v -> %v", before, after)
	}
	if want := rr.IssuedAt.Add(90 * 24 * time.Hour); !rr.NotAfter.Equal(want) {
		t.Fatalf("not_after key baru = %v, ingin %v (masa berlaku penuh)", rr.NotAfter, want)
	}
}

// TestRotateButuhPermissionDeviceRotate: operasi ganti key material tidak
// boleh dilakukan anggota tanpa device:rotate (RESTRICTED_MEMBER).
func TestRotateButuhPermissionDeviceRotate(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Izin")

	restricted := &client{t: t, base: f.base}
	restricted.registerTok(nextEmail("cred-restricted"))
	inviteAndAccept(t, f.owner, restricted, f.familyID, authz.RoleRestrictedMember, "")

	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	status, body := f.rotate(t, restricted, dev,
		rotateBody(t, dev, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t)))
	if status != http.StatusForbidden {
		t.Fatalf("rotasi tanpa device:rotate harus 403, dapat %d body=%s", status, body)
	}
	assertRotationDitolakSepenuhnya(t, dev)
}

// TestRotateTidakBisaLintasFamily: anggota family lain tidak bisa mengikat key
// miliknya ke device keluarga ini.
func TestRotateTidakBisaLintasFamily(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Isolasi")

	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	status, body := f.rotate(t, f.outsider, dev,
		rotateBody(t, dev, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t)))
	if status != http.StatusNotFound && status != http.StatusForbidden {
		t.Fatalf("rotasi lintas family harus 404/403, dapat %d body=%s", status, body)
	}
	assertRotationDitolakSepenuhnya(t, dev)
}

// assertRotationDitolakSepenuhnya memastikan credential lama utuh dan tidak ada
// key baru yang tersimpan. Ini yang membuat penolakan otorisasi bermakna: kalau
// key baru sempat tersimpan sebelum penolakan, key itu sudah bocor.
func assertRotationDitolakSepenuhnya(t *testing.T, dev *enrolledDevice) {
	t.Helper()
	if got := readCredential(t, dev.CredentialID).Status; got != "ACTIVE" {
		t.Fatalf("credential lama berubah jadi %q padahal rotasi ditolak", got)
	}
	var activeCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1 AND status = 'ACTIVE'`,
		dev.DeviceID).Scan(&activeCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if activeCount != 1 {
		t.Fatalf("credential ACTIVE = %d, ingin 1 (key baru tidak boleh tersimpan)", activeCount)
	}
}

// TestRotateTanpaProofDitolak: server tidak boleh mengikat key milik siapa saja
// hanya karena pemanggil berizin. Wajib ada bukti kepemilikan private key baru.
func TestRotateTanpaProofDitolak(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Proof")
	_, _, newPubPEM := credentialtest.KeyPair(t)
	_, otherPriv, _ := credentialtest.KeyPair(t)

	cases := []struct {
		name string
		body map[string]any
	}{
		{"proof kosong", map[string]any{
			"new_public_key_pem": newPubPEM, "proof_of_possession": "", "nonce": "nonce-abcd-1234"}},
		{"proof bukan base64", map[string]any{
			"new_public_key_pem": newPubPEM, "proof_of_possession": "!!!", "nonce": "nonce-abcd-1234"}},
		{"proof milik private key lain", rotateBody(t, dev, newPubPEM, otherPriv,
			time.Now().UTC(), "nonce-abcd-1234")},
		{"nonce kosong", func() map[string]any {
			_, p, _ := credentialtest.KeyPair(t)
			b := rotateBody(t, dev, newPubPEM, p, time.Now().UTC(), "nonce-abcd-1234")
			b["nonce"] = ""
			return b
		}()},
		{"nonce terlalu pendek", func() map[string]any {
			_, p, _ := credentialtest.KeyPair(t)
			b := rotateBody(t, dev, newPubPEM, p, time.Now().UTC(), "abc")
			return b
		}()},
		{"public key bukan Ed25519", func() map[string]any {
			_, p, _ := credentialtest.KeyPair(t)
			b := rotateBody(t, dev, newPubPEM, p, time.Now().UTC(), "nonce-abcd-1234")
			b["new_public_key_pem"] = "-----BEGIN PUBLIC KEY-----\nZm9vYmFy\n-----END PUBLIC KEY-----\n"
			return b
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := f.rotate(t, f.guardian, dev, tc.body)
			if status == http.StatusCreated {
				t.Fatalf("rotasi tanpa proof yang benar harus ditolak, dapat 201: %s", body)
			}
			assertRotationDitolakSepenuhnya(t, dev)
		})
	}
}

// TestRotateProofTidakBisaDipakaiUlang: proof yang berhasil sekali tidak
// berlaku lagi karena credential lama sudah ROTATED sehingga tidak punya target.
func TestRotateProofTidakBisaDipakaiUlang(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Replay")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)

	body := rotateBody(t, dev, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t))
	status, respBody := f.rotate(t, f.guardian, dev, body)
	if status != http.StatusCreated {
		t.Fatalf("rotate: status=%d body=%s", status, respBody)
	}
	// Kirim ulang body yang persis sama.
	status, respBody = f.rotate(t, f.guardian, dev, body)
	if status == http.StatusCreated {
		t.Fatalf("proof yang sama harus tidak bisa dipakai dua kali, dapat 201: %s", respBody)
	}
}

// TestRotateProofHarusSegar: waktu yang dipilih device sendiri, jadi server
// wajib menolaknya kalau terlalu lama atau terlalu jauh di masa depan. Tanpa
// pemeriksaan ini, proof lama yang berhasil dicuri bisa dipakai ulang.
func TestRotateProofHarusSegar(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Segar")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)

	cases := []struct {
		name  string
		at    time.Time
		nonce string
	}{
		{"terlalu lama (1 jam lalu)", time.Now().UTC().Add(-time.Hour), "nonce-abcd-1234"},
		{"sangat lama (1 hari lalu)", time.Now().UTC().Add(-24 * time.Hour), "nonce-abcd-1234"},
		{"terlalu jauh di masa depan (1 jam)", time.Now().UTC().Add(time.Hour), "nonce-abcd-1234"},
		{"waktu nol", time.Time{}, "nonce-abcd-1234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := f.rotate(t, f.guardian, dev,
				rotateBody(t, dev, newPubPEM, newPriv, tc.at, tc.nonce))
			if status == http.StatusCreated {
				t.Fatalf("proof dengan waktu %v harus ditolak, dapat 201: %s", tc.at, body)
			}
			assertRotationDitolakSepenuhnya(t, dev)
		})
	}

	// Batas jendela yang diterima: waktu dalam 5 menit ke belakang dan tidak
	// lebih dari toleransi skew ke depan tetap diterima.
	t.Run("tepat pada batas bawah jendela", func(t *testing.T) {
		at := time.Now().UTC().Add(-4 * time.Minute)
		status, body := f.rotate(t, f.guardian, dev,
			rotateBody(t, dev, newPubPEM, newPriv, at, "nonce-abcd-1234"))
		if status != http.StatusCreated {
			t.Fatalf("proof 4 menit lalu harus diterima, dapat %d body=%s", status, body)
		}
	})
}

// TestRotateProofTerikatPadaWaktuTersebut: signature yang sah untuk waktu T
// tidak boleh berlaku untuk waktu T yang berbeda. Ini yang membuat proof punya
// umur: kalau tidak terikat ke waktu, proof bisa dipakai selamanya.
func TestRotateProofTerikatPadaWaktuTersebut(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP IkatWaktu")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)

	// Tanda tangan atas waktu "sekarang", tapi request mengirim waktu lain.
	proof := credentialtest.Sign(t, newPriv, credentialtest.RotateProof(
		dev.DeviceID, newPubPEM, dev.CredentialID, time.Now().UTC(), "nonce-abcd-1234"))
	status, body := f.rotate(t, f.guardian, dev, map[string]any{
		"new_public_key_pem":  newPubPEM,
		"proof_of_possession": proof,
		"nonce":               "nonce-abcd-1234",
		// Waktu berbeda dari yang ditandatangani.
		"issued_at": time.Now().UTC().Add(-2 * time.Minute),
	})
	if status == http.StatusCreated {
		t.Fatalf("proof yang terikat waktu lain harus ditolak, dapat 201: %s", body)
	}
	assertRotationDitolakSepenuhnya(t, dev)
}

// TestRotateProofTerikatPadaCredentialLain: proof harus terikat pada credential
// lama yang sedang diganti.
func TestRotateProofTerikatPadaCredentialLain(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP IkatCred")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	other := f.enrollApproved(t, "HP Lain")

	// Tanda tangan dengan credential_id device lain.
	proof := credentialtest.Sign(t, newPriv, credentialtest.RotateProof(
		dev.DeviceID, newPubPEM, other.CredentialID, time.Now().UTC(), "nonce-abcd-1234"))
	status, body := f.rotate(t, f.guardian, dev, map[string]any{
		"new_public_key_pem": newPubPEM, "proof_of_possession": proof,
		"nonce": "nonce-abcd-1234", "issued_at": time.Now().UTC(),
	})
	if status == http.StatusCreated {
		t.Fatalf("proof yang terikat credential lain harus ditolak, dapat 201: %s", body)
	}
	assertRotationDitolakSepenuhnya(t, dev)
}

// TestRotateMenolakKeyYangSudahDipakaiDeviceLain: anti-clone. Satu private key
// tidak boleh dipasang ke dua device.
func TestRotateMenajakKeySudahAdaDiDeviceLain(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev1 := f.enrollApproved(t, "HP Clone 1")
	dev2 := f.enrollApproved(t, "HP Clone 2")

	// Paksa key device1 supaya sama persis dengan key baru yang akan dicoba.
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	if _, err := testPool.Exec(t.Context(), `
		UPDATE device_credentials SET public_key_pem = $2, fingerprint = $3
		 WHERE credential_id = $1`, dev1.CredentialID, newPubPEM,
		credentialtest.Fingerprint(newPubPEM)); err != nil {
		t.Fatalf("siapkan key bersama: %v", err)
	}

	status, body := f.rotate(t, f.guardian, dev2,
		rotateBody(t, dev2, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t)))
	if status == http.StatusCreated {
		t.Fatalf("key milik device lain tidak boleh dipakai, dapat 201: %s", body)
	}
	if got := readCredential(t, dev2.CredentialID).Status; got != "ACTIVE" {
		t.Fatalf("credential device2 berubah jadi %q padahal rotasi ditolak", got)
	}
}

// TestRotateGagalPadaDeviceBelumDisetujui: device PENDING tidak bisa me-rotasi
// key-nya sendiri tanpa melalui approval.
func TestRotateGagalPadaDeviceBelumDisetujui(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	pc := f.createPairing(t, f.owner)
	_, _, pubPEM := credentialtest.KeyPair(t)
	status, body := enrollQR(t, f.base, pc.QRPayload, f.familyID, "HP Pending", pubPEM)
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	deviceID := decodeEnroll(t, body).Device.DeviceID
	path := "/api/v1/family/" + f.familyID + "/devices/" + deviceID

	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	proof := credentialtest.Sign(t, newPriv, credentialtest.RotateProof(
		deviceID, newPubPEM, "", time.Now().UTC(), "nonce-abcd-1234"))
	status, body, _ = f.guardian.do(http.MethodPost, path+"/credentials/rotate", map[string]any{
		"new_public_key_pem": newPubPEM, "proof_of_possession": proof,
		"nonce": "nonce-abcd-1234", "issued_at": time.Now().UTC()}, nil)
	if status == http.StatusCreated {
		t.Fatalf("rotasi device PENDING harus ditolak, dapat 201: %s", body)
	}
	// Device PENDING tetap PENDING dan tetap tidak punya credential.
	var credCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1`, deviceID).Scan(&credCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if credCount != 0 {
		t.Fatalf("device PENDING punya %d credential, ingin 0", credCount)
	}
}

// TestRotasiBerkalMembentukRantaiLineage adalah regression untuk index unik satu
// credential ACTIVE per device, sekaligus untuk constraint lineage: rotasi
// kedua, ketiga, dan seterusnya harus tetap bisa terjadi.
func TestRotasiBerkalMembentukRantaiLineage(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Rantai")

	ids := []string{dev.CredentialID}
	for i := range 3 {
		_, newPriv, newPubPEM := credentialtest.KeyPair(t)
		current := *dev
		current.CredentialID = ids[len(ids)-1]
		rr := f.rotateOK(t, f.guardian, &current, newPubPEM, newPriv)
		if rr.RotatedFrom != ids[len(ids)-1] {
			t.Fatalf("rotasi ke-%d: rotated_from = %q, ingin %q", i+1, rr.RotatedFrom, ids[len(ids)-1])
		}
		ids = append(ids, rr.CredentialID)
	}

	var activeCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1 AND status = 'ACTIVE'`,
		dev.DeviceID).Scan(&activeCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if activeCount != 1 {
		t.Fatalf("credential ACTIVE = %d setelah 3 rotasi, ingin 1", activeCount)
	}
	for i, id := range ids {
		c := readCredential(t, id)
		if i == 0 {
			if c.Status != "ROTATED" {
				t.Fatalf("credential pertama status = %q, ingin ROTATED", c.Status)
			}
			if c.RotatedFrom != nil {
				t.Fatal("credential pertama tidak boleh punya lineage")
			}
			continue
		}
		if c.RotatedFrom == nil || *c.RotatedFrom != ids[i-1] {
			t.Fatalf("lineage credential %d = %v, ingin %s", i, c.RotatedFrom, ids[i-1])
		}
		want := "ROTATED"
		if i == len(ids)-1 {
			want = "ACTIVE"
		}
		if c.Status != want {
			t.Fatalf("status credential %d = %q, ingin %q", i, c.Status, want)
		}
	}
}

// TestRotasiBersamaanHanyaSatuYangBerhasil: dua permintaan rotasi bersamaan
// tidak boleh menghasilkan dua credential ACTIVE.
func TestRotasiBersamaanHanyaSatuYangBerhasil(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Race")

	const n = 5
	// Kunci dan body disiapkan DI LUAR goroutine: t.Fatalf dari goroutine test
	// lain tidak diizinkan, dan pembuatan key tidak boleh jadi bagian dari race.
	bodies := make([]map[string]any, n)
	for i := range n {
		_, priv, pubPEM := credentialtest.KeyPair(t)
		bodies[i] = rotateBody(t, dev, pubPEM, priv, time.Now().UTC(), credentialtest.RandomNonce(t))
	}

	var wg sync.WaitGroup
	results := make([]int, n)
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // lepas semua sekaligus supaya benar-benar bersamaan
			status, _ := f.rotate(t, f.guardian, dev, bodies[i])
			results[i] = status
		}(i)
	}
	close(start)
	wg.Wait()

	sukses := 0
	for _, st := range results {
		if st == http.StatusCreated {
			sukses++
		}
	}
	if sukses != 1 {
		t.Fatalf("rotasi bersamaan yang berhasil = %d, ingin tepat 1 (status: %v)", sukses, results)
	}
	var activeCount int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1 AND status = 'ACTIVE'`,
		dev.DeviceID).Scan(&activeCount); err != nil {
		t.Fatalf("query: %v", err)
	}
	if activeCount != 1 {
		t.Fatalf("credential ACTIVE setelah rotasi bersamaan = %d, ingin 1", activeCount)
	}
}

// ===========================================================================
// B. PENCABUTAN
// ===========================================================================

// TestRevokeCredentialTidakMengubahDeviceTrust: mencabut credential TIDAK boleh
// mencabut device. Device TRUSTED + credential REVOKED adalah kondisi valid.
func TestRevokeCredentialTidakMengubahDeviceTrust(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Revoke Cred")

	status, body, _ := f.guardian.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{"reason": "perangkat hilang"}, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke credential: status=%d body=%s", status, body)
	}
	var rv revokeResp
	if err := json.Unmarshal(body, &rv); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, body)
	}
	if rv.Count != 1 || len(rv.RevokedCredentials) != 1 || rv.RevokedCredentials[0] != dev.CredentialID {
		t.Fatalf("hasil revoke salah: %+v", rv)
	}

	c := readCredential(t, dev.CredentialID)
	if c.Status != "REVOKED" {
		t.Fatalf("status credential = %q, ingin REVOKED", c.Status)
	}
	if c.RevokedBy == nil {
		t.Fatal("revoked_by harus mencatat siapa yang mencabut")
	}
	var trust string
	if err := testPool.QueryRow(t.Context(),
		`SELECT trust_status FROM devices WHERE device_id = $1`, dev.DeviceID).Scan(&trust); err != nil {
		t.Fatalf("query device: %v", err)
	}
	if trust != "TRUSTED" {
		t.Fatalf("trust device = %q, ingin TRUSTED (revoke credential tidak boleh mengubah trust)", trust)
	}
}

// TestRevokeCredentialButuhAlasan: tidak ada pencabutan tanpa jejak.
func TestRevokeCredentialButuhAlasan(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Alasan")

	status, body, _ := f.guardian.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("revoke tanpa alasan harus 400, dapat %d body=%s", status, body)
	}
	if readCredential(t, dev.CredentialID).Status != "ACTIVE" {
		t.Fatal("credential harus tetap ACTIVE setelah revoke ditolak")
	}
}

// TestRevokeCredentialTidakBisaLintasFamily: anggota family lain tidak boleh
// mematikan device keluarga ini.
func TestRevokeCredentialTidakBisaLintasFamily(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Family")

	status, body, _ := f.outsider.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{"reason": "bukan device saya"}, nil)
	if status != http.StatusNotFound && status != http.StatusForbidden {
		t.Fatalf("revoke lintas family harus 404/403, dapat %d body=%s", status, body)
	}
	if readCredential(t, dev.CredentialID).Status != "ACTIVE" {
		t.Fatal("credential harus tetap ACTIVE setelah percobaan lintas family")
	}
}

// TestRevokeCredentialMilikDeviceLainDitolak: credential_id device lain pada
// request device ini harus ditolak, bukan mencabut credential yang salah.
func TestRevokeCredentialMilikDeviceLainDitolak(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev1 := f.enrollApproved(t, "HP A")
	dev2 := f.enrollApproved(t, "HP B")

	status, body, _ := f.guardian.do(http.MethodPost, dev1.Path+"/credentials/revoke",
		map[string]string{"reason": "salah target", "credential_id": dev2.CredentialID}, nil)
	if status == http.StatusOK {
		t.Fatalf("credential milik device lain tidak boleh dicabut, dapat 200: %s", body)
	}
	if readCredential(t, dev2.CredentialID).Status != "ACTIVE" {
		t.Fatal("credential device lain tidak boleh terpengaruh")
	}
	if readCredential(t, dev1.CredentialID).Status != "ACTIVE" {
		t.Fatal("credential device sendiri juga tidak boleh terpengaruh")
	}
}

// TestRevokeCredentialYangSudahRotatoDitolak: credential terminal tidak boleh
// ditulis ulang, karena itu menghapus bukti bahwa key pernah tidak berlaku.
func TestRevokeCredentialYangSudahRotatoDitolak(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Terminal")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	if readCredential(t, dev.CredentialID).Status != "ROTATED" {
		t.Fatal("credential lama harus ROTATED")
	}
	status, body, _ := f.guardian.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{"reason": "coba", "credential_id": dev.CredentialID}, nil)
	if status == http.StatusOK {
		t.Fatalf("credential ROTATED tidak boleh bisa di-revoke, dapat 200: %s", body)
	}
	if readCredential(t, dev.CredentialID).Status != "ROTATED" {
		t.Fatal("status credential lama tidak boleh berubah")
	}
}

// TestRevokeSemuaCredentialAktifSetelahRotasi: setelah rotasi, mencabut tanpa
// credential_id harus mematikan key yang sekarang aktif, bukan key lama.
func TestRevokeSemuaCredentialAktifSetelahRotasi(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Semua")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	rr := f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	status, body, _ := f.guardian.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{"reason": "device hilang"}, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke: status=%d body=%s", status, body)
	}
	var rv revokeResp
	_ = json.Unmarshal(body, &rv)
	if rv.Count != 1 || rv.RevokedCredentials[0] != rr.CredentialID {
		t.Fatalf("revoke harus menyasar credential aktif yang baru: %+v", rv)
	}
	if readCredential(t, rr.CredentialID).Status != "REVOKED" {
		t.Fatal("credential baru harus REVOKED")
	}
	if readCredential(t, dev.CredentialID).Status != "ROTATED" {
		t.Fatal("riwayat credential lama harus tetap ROTATED, tidak ditimpa")
	}
}

// ===========================================================================
// C. AUTENTIKASI (fondasi, tanpa transport)
// ===========================================================================

// TestAuthenticateGagalUntukSemuaAlasanSalah: setiap jalur penolakan dicek
// satu per satu, supaya ada yang belum ter-cover bisa langsung terlihat.
func TestAuthenticateGagalUntukSemuaAlasanSalah(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Auth")
	dev2 := f.enrollApproved(t, "HP Auth2")

	msg := []byte("gateway-challenge-0001")
	good := credentialtest.Sign(t, dev.PrivateKey, msg)
	now := time.Now().UTC()

	cases := []struct {
		name string
		req  device.AuthRequest
	}{
		{"credential tidak dikenal",
			deviceAuthRequest("00000000-0000-0000-0000-000000000000", dev.DeviceID, msg, good)},
		{"credential milik device lain (device diklaim device ini)",
			deviceAuthRequest(dev2.CredentialID, dev.DeviceID, msg, good)},
		{"signature dari private key lain",
			deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg,
				credentialtest.Sign(t, dev2.PrivateKey, msg))},
		{"message berbeda dari yang ditandatangani",
			deviceAuthRequest(dev.CredentialID, dev.DeviceID, []byte("challenge-0002"), good)},
		{"signature bukan base64",
			deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, "!!!bukan-base64!!!")},
		{"signature kosong",
			deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, "")},
		{"message kosong",
			deviceAuthRequest(dev.CredentialID, dev.DeviceID, nil, good)},
		{"credential id kosong",
			deviceAuthRequest("", dev.DeviceID, msg, good)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := deviceSvcForTest(t).Authenticate(t.Context(), tc.req, now, deviceMeta()); err == nil {
				t.Fatal("Authenticate harus menolak, tapi berhasil")
			}
		})
	}
}

// TestAuthenticateBerhasilUntukSignatureYangSah: kasus positif.
func TestAuthenticateBerhasilUntukSignatureYangSah(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Auth OK")

	msg := []byte("gateway-challenge-0001")
	res, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg,
			credentialtest.Sign(t, dev.PrivateKey, msg)), time.Now().UTC(), deviceMeta())
	if err != nil {
		t.Fatalf("Authenticate menolak signature yang sah: %v", err)
	}
	if res.DeviceID != dev.DeviceID || res.CredentialID != dev.CredentialID {
		t.Fatalf("hasil Authenticate salah: %+v", res)
	}
	// Authenticate tanpa DeviceID (device tidak diklaim) tetap boleh: yang
	// menentukan adalah credential itu sendiri milik device mana.
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, "", msg,
			credentialtest.Sign(t, dev.PrivateKey, msg)), time.Now().UTC(), deviceMeta()); err != nil {
		t.Fatalf("auth tanpa device_id harus berhasil: %v", err)
	}
}

// TestAuthenticateMemisahkanStatusCredentialDanStatusTrust adalah pengaman
// utama pemisahan state: credential ACTIVE pada device yang tidak dipercaya
// tetap tidak boleh authenticate, dan sebaliknya.
func TestAuthenticateMemisahkanStatusCredentialDanStatusTrust(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)

	// (1) Device PENDING tidak punya credential sama sekali.
	pc := f.createPairing(t, f.owner)
	_, _, pendingPEM := credentialtest.KeyPair(t)
	status, body := enrollQR(t, f.base, pc.QRPayload, f.familyID, "HP PENDING", pendingPEM)
	if status != http.StatusCreated {
		t.Fatalf("enroll: status=%d body=%s", status, body)
	}
	pendingID := decodeEnroll(t, body).Device.DeviceID
	var pendingCreds int
	if err := testPool.QueryRow(t.Context(),
		`SELECT count(*) FROM device_credentials WHERE device_id = $1`, pendingID).Scan(&pendingCreds); err != nil {
		t.Fatalf("query: %v", err)
	}
	if pendingCreds != 0 {
		t.Fatal("device PENDING tidak boleh punya credential")
	}

	// (2) Device TRUSTED tapi SUSPENDED: credential tetap ACTIVE, tapi auth
	// harus gagal. Inilah bukti dua status dicek terpisah.
	dev := f.enrollApproved(t, "HP SUSPEND")
	msg := []byte("challenge-suspend")
	sig := credentialtest.Sign(t, dev.PrivateKey, msg)
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err != nil {
		t.Fatalf("auth sebelum suspend harus berhasil: %v", err)
	}
	status, body, _ = f.guardian.do(http.MethodPost, dev.Path+"/suspend",
		map[string]string{"reason": "mencurigakan"}, nil)
	f.guardian.mustStatus(status, http.StatusOK, body, "suspend")
	if readCredential(t, dev.CredentialID).Status != "ACTIVE" {
		t.Fatal("suspend tidak boleh mencabut credential")
	}
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err == nil {
		t.Fatal("device SUSPENDED tidak boleh authenticate meski credential ACTIVE")
	}

	// (3) Setelah device REVOKED, credential-nya ikut REVOKED dan auth gagal.
	status, body, _ = f.guardian.do(http.MethodPost, dev.Path+"/unsuspend",
		map[string]string{}, nil)
	f.guardian.mustStatus(status, http.StatusOK, body, "unsuspend")
	status, body, _ = f.guardian.do(http.MethodPost, dev.Path+"/revoke",
		map[string]string{"reason": "dicuri"}, nil)
	f.guardian.mustStatus(status, http.StatusNoContent, body, "revoke")
	if readCredential(t, dev.CredentialID).Status != "REVOKED" {
		t.Fatal("credential device REVOKED harus ikut REVOKED")
	}
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err == nil {
		t.Fatal("device REVOKED tidak boleh authenticate")
	}
}

// TestAuthenticateMenolakCredentialKedaluwarsa: kelayakan dihitung dari
// not_after memakai jam server, bukan dari kolom status.
func TestAuthenticateMenolakCredentialKedaluwarsa(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Expire")
	msg := []byte("challenge-expire")
	sig := credentialtest.Sign(t, dev.PrivateKey, msg)

	if _, err := testPool.Exec(t.Context(),
		`UPDATE device_credentials SET not_after = now() - interval '1 hour'
		 WHERE credential_id = $1`, dev.CredentialID); err != nil {
		t.Fatalf("majukan not_after: %v", err)
	}
	// Status masih ACTIVE, jadi penolakan HARUS datang dari not_after, bukan status.
	if readCredential(t, dev.CredentialID).Status != "ACTIVE" {
		t.Fatal("test ini butuh credential berstatus ACTIVE")
	}
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err == nil {
		t.Fatal("credential yang lewat not_after tidak boleh authenticate")
	}

	// Dikembalikan ke masa depan: authenticate lagi harus berhasil. Ini
	// memastikan penolakan tadi benar-benar karena waktu, bukan karena sesuatu
	// yang rusak permanen.
	if _, err := testPool.Exec(t.Context(),
		`UPDATE device_credentials SET not_after = now() + interval '90 days'
		 WHERE credential_id = $1`, dev.CredentialID); err != nil {
		t.Fatalf("kembalikan not_after: %v", err)
	}
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err != nil {
		t.Fatalf("credential yang masih valid harus authenticate: %v", err)
	}
}

// TestAuthenticateMenolakCredentialBelumBerlaku mengunci sisi bawah jendela
// validity: credential yang not_before-nya belum tercapai harus ditolak.
//
// Dua alasan test ini ada. Pertama, not_before adalah bagian dari kontrak
// domain model Step 4, dan tanpa test tidak ada yang mencegah kolom itu
// diabaikan atau dihapus diam-diam. Kedua, penolakan harus datang dari
// not_before dengan kode error yang berbeda dari EXPIRED: keduanya adalah
// "di luar jendela", tapi hanya satu yang berarti "perlu rotasi".
func TestAuthenticateMenolakCredentialBelumBerlaku(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP NotYet")
	msg := []byte("challenge-not-yet")
	sig := credentialtest.Sign(t, dev.PrivateKey, msg)

	// Majukan not_before ke masa depan. Status tetap ACTIVE dan not_after
	// tetap di masa depan, jadi satu-satunya alasan penolakan adalah not_before.
	if _, err := testPool.Exec(t.Context(),
		`UPDATE device_credentials
		    SET not_before = now() + interval '1 hour', not_after = now() + interval '90 days'
		  WHERE credential_id = $1`, dev.CredentialID); err != nil {
		t.Fatalf("majukan not_before: %v", err)
	}
	cred := readCredential(t, dev.CredentialID)
	if cred.Status != "ACTIVE" {
		t.Fatalf("test ini butuh status ACTIVE, dapat %s", cred.Status)
	}

	_, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta())
	if err == nil {
		t.Fatal("credential yang belum melewati not_before tidak boleh authenticate")
	}
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		t.Fatalf("err = %v, ingin *domain.Error", err)
	}
	if domainErr.Code != domain.CodeCredentialNotYetValid {
		t.Fatalf("kode error = %q, ingin %q", domainErr.Code, domain.CodeCredentialNotYetValid)
	}
	// Bukan EXPIRED: kedua sisi jendela punya arti berbeda bagi UI/agent.
	if domainErr.Code == domain.CodeCredentialExpired {
		t.Fatal("credential belum berlaku tidak boleh dilaporkan sebagai EXPIRED")
	}

	// Setelah not_before tercapai, credential harus bisa dipakai lagi. Ini
	// memastikan penolakan tadi benar-benar karena waktu, bukan kerusakan lain.
	if _, err := testPool.Exec(t.Context(),
		`UPDATE device_credentials SET not_before = now() - interval '1 minute'
		  WHERE credential_id = $1`, dev.CredentialID); err != nil {
		t.Fatalf("kembalikan not_before: %v", err)
	}
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err != nil {
		t.Fatalf("credential yang sudah mulai berlaku harus authenticate: %v", err)
	}
}

// TestExpiryTidakBergeserSaatSessionTimeZoneBerubah mengunci bug timezone yang
// nyata terjadi di Step 4: perbandingan `now() AT TIME ZONE 'UTC'` terhadap
// kolom timestamptz menghasilkan batas yang bergeser beberapa jam di server
// dengan zona non-UTC. Developer's PostgreSQL lokal berjalan di Asia/Bangkok
// (UTC+7), sehingga credential bisa terlihat belum kedaluwarsa jauh setelah
// batasnya.
//
// Test ini mengubah TimeZone SESI di dalam transaksi, menjalankan sweep expiry,
// lalu membandingkan hasilnya dengan TimeZone UTC pada data yang identik. Bila
// ada SQL yang memakai AT TIME ZONE, hasilnya akan berbeda dan test gagal.
func TestExpiryTidakBergeserSaatSessionTimeZoneBerubah(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)

	// Satu device, di-sweep dua kali dengan zona berbeda. Data dikembalikan
	// ke ACTIVE di antara kedua sweep, karena sweep pertama akan menandai
	// baris yang sama menjadi EXPIRED dan membuat sweep kedua sia-sia.
	dev := f.enrollApproved(t, "HP Timezone")
	expire := func() {
		t.Helper()
		if _, err := testPool.Exec(t.Context(),
			`UPDATE device_credentials SET not_after = now() - interval '1 hour'
			  WHERE credential_id = $1`, dev.CredentialID); err != nil {
			t.Fatalf("set kedaluwarsa: %v", err)
		}
	}
	restore := func() {
		t.Helper()
		if _, err := testPool.Exec(t.Context(),
			`UPDATE device_credentials
			    SET status = 'ACTIVE', not_after = now() + interval '90 days'
			  WHERE credential_id = $1`, dev.CredentialID); err != nil {
			t.Fatalf("restore credential: %v", err)
		}
	}

	svc := deviceSvcForTest(t)

	// Sweep pertama: session TimeZone = UTC.
	expire()
	resUTC, err := svc.MarkExpiredTodayInZone(t.Context(), "UTC")
	if err != nil {
		t.Fatalf("sweep di UTC: %v", err)
	}
	if got := readCredential(t, dev.CredentialID).Status; got != "EXPIRED" {
		t.Fatalf("sweep UTC menghasilkan status %q, ingin EXPIRED", got)
	}

	// Sweep kedua: session TimeZone = Asia/Bangkok (UTC+7, zona dev lokal).
	// Data identik, hanya zona sesi yang berbeda.
	restore()
	expire()
	resBKK, err := svc.MarkExpiredTodayInZone(t.Context(), "Asia/Bangkok")
	if err != nil {
		t.Fatalf("sweep di Asia/Bangkok: %v", err)
	}
	if got := readCredential(t, dev.CredentialID).Status; got != "EXPIRED" {
		t.Fatalf("sweep Asia/Bangkok menghasilkan status %q, ingin EXPIRED. "+
			"Batas expiry bergeser => ada SQL yang kehilangan zona waktu", got)
	}

	// Cardinality harus sama: credential yang sama, ambang yang sama.
	if resUTC.Expired == 0 {
		t.Fatal("sweep dengan TimeZone UTC harus menandai minimal satu credential")
	}
	if resBKK.Expired != resUTC.Expired {
		t.Fatalf("jumlah EXPIRED berbeda antar zona: UTC=%d Asia/Bangkok=%d. "+
			"Perbandingan waktu SQL hampir pasti memakai AT TIME ZONE 'UTC'", resUTC.Expired, resBKK.Expired)
	}
}

// TestAuthenticateSetelahRotasi: key lama langsung tidak berlaku setelah
// rotasi, bukan hanya setelah credential lama kedaluwarsa.
func TestAuthenticateSetelahRotasi(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Rotasi Auth")

	oldMsg := []byte("challenge-old")
	oldSig := credentialtest.Sign(t, dev.PrivateKey, oldMsg)
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, oldMsg, oldSig),
		time.Now().UTC(), deviceMeta()); err != nil {
		t.Fatalf("auth dengan key lama harus berhasil sebelum rotasi: %v", err)
	}

	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	rr := f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, oldMsg, oldSig),
		time.Now().UTC(), deviceMeta()); err == nil {
		t.Fatal("credential lama harus ditolak setelah rotasi")
	}
	newMsg := []byte("challenge-new")
	newSig := credentialtest.Sign(t, newPriv, newMsg)
	res, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(rr.CredentialID, dev.DeviceID, newMsg, newSig),
		time.Now().UTC(), deviceMeta())
	if err != nil {
		t.Fatalf("credential baru harus bisa authenticate: %v", err)
	}
	if res.CredentialID != rr.CredentialID {
		t.Fatalf("auth memakai credential yang salah: %s", res.CredentialID)
	}
}

// TestAuthenticateSetelahCredentialDicabutDitolak: revoke langsung memutus akses.
func TestAuthenticateSetelahCredentialDicabutDitolak(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Cabut Auth")
	msg := []byte("challenge-revoke")
	sig := credentialtest.Sign(t, dev.PrivateKey, msg)

	status, body, _ := f.guardian.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{"reason": "perangkat hilang"}, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke: status=%d body=%s", status, body)
	}
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, sig),
		time.Now().UTC(), deviceMeta()); err == nil {
		t.Fatal("credential yang dicabut tidak boleh authenticate")
	}
}

// TestAuthenticateMenolakCredentialBerstatusRotato: credential terminal
// ditolak walau not_after masih jauh dan signature benar.
func TestAuthenticateMenolakCredentialBerstatusRotato(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Terminal Auth")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	if readCredential(t, dev.CredentialID).NotAfter == nil {
		t.Fatal("credential lama masih punya not_after")
	}
	msg := []byte("challenge-terminal")
	if _, err := deviceSvcForTest(t).Authenticate(t.Context(),
		deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg,
			credentialtest.Sign(t, dev.PrivateKey, msg)),
		time.Now().UTC(), deviceMeta()); err == nil {
		t.Fatal("credential ROTATED tidak boleh authenticate walau not_after masih valid")
	}
}

// ===========================================================================
// D. TIDAK ADA KEBOCORAN SECRET
// ===========================================================================

// TestTidakAdaSecretDiResponseRotasi: response tidak memuat private key dan
// tidak perlu memuat public key penuh.
func TestTidakAdaSecretDiResponseRotasi(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Leak")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)

	status, body := f.rotate(t, f.guardian, dev,
		rotateBody(t, dev, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t)))
	if status != http.StatusCreated {
		t.Fatalf("rotate: status=%d body=%s", status, body)
	}
	s := string(body)
	mustNotContain(t, s, b64(newPriv), "response rotasi")
	mustNotContain(t, s, b64(newPriv.Seed()), "response rotasi")
	mustNotContain(t, s, "PRIVATE KEY", "response rotasi")
	mustNotContain(t, s, "private_key", "response rotasi")
	mustNotContain(t, s, newPubPEM, "response rotasi")
	// Yang dikembalikan hanya identifier dan masa berlaku.
	if !strings.Contains(s, "not_after") {
		t.Fatalf("response rotasi harus memuat not_after: %s", s)
	}
}

// TestTidakAdaSecretDiAudit: audit tidak memuat private key, signature, maupun
// message yang ditandatangani.
func TestTidakAdaSecretDiAudit(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Audit")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	status, _ := f.rotate(t, f.guardian, dev,
		rotateBody(t, dev, newPubPEM, newPriv, time.Now().UTC(), credentialtest.RandomNonce(t)))
	if status != http.StatusCreated {
		t.Fatalf("rotate: status=%d", status)
	}

	// Signature dan message yang sama seperti pada percobaan yang gagal, supaya
	// kalau bocor berarti benar-benar bocor.
	msg := []byte("challenge-audit-rahasia")
	badSig := credentialtest.Sign(t, newPriv, msg)
	for range 3 {
		_, _ = deviceSvcForTest(t).Authenticate(t.Context(),
			deviceAuthRequest(dev.CredentialID, dev.DeviceID, msg, "!!signature-salah!!"),
			time.Now().UTC(), deviceMeta())
	}
	_ = badSig

	all := strings.Join(readAuditDetails(t, f.familyID, "credential"), "\n")
	mustNotContain(t, all, b64(newPriv), "audit")
	mustNotContain(t, all, b64(newPriv.Seed()), "audit")
	mustNotContain(t, all, "BEGIN PRIVATE KEY", "audit")
	mustNotContain(t, all, "signature-salah", "audit")
	mustNotContain(t, all, "challenge-audit-rahasia", "audit")
	mustNotContain(t, all, newPubPEM, "audit")
}

// TestMutasiCredentialSelaluTercatatDiAudit: setiap perubahan state credential
// punya jejak audit dengan aktor yang bisa diidentifikasi.
func TestMutasiCredentialSelaluTercatatDiAudit(t *testing.T) {
	f, _ := newPairFixture(t, 50, 50, time.Minute)
	dev := f.enrollApproved(t, "HP Jejak")
	_, newPriv, newPubPEM := credentialtest.KeyPair(t)
	f.rotateOK(t, f.guardian, dev, newPubPEM, newPriv)

	status, _, _ := f.guardian.do(http.MethodPost, dev.Path+"/credentials/revoke",
		map[string]string{"reason": "perangkat hilang"}, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke: status=%d", status)
	}

	all := strings.Join(readAuditDetails(t, f.familyID, "credential"), "\n")
	for _, want := range []string{"credential.rotated", "credential.revoked", "key_id", "rotated_from"} {
		if !strings.Contains(all, want) {
			t.Errorf("audit tidak memuat %q", want)
		}
	}
}

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/authn"
	"familycontrol/internal/authz"
	"familycontrol/internal/config"
	"familycontrol/internal/db"
	"familycontrol/internal/device"
	"familycontrol/internal/domain"
	"familycontrol/internal/family"
	"familycontrol/internal/idempotency"
	"familycontrol/internal/ratelimit"

	"github.com/jackc/pgx/v5/pgxpool"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func trunc(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

var (
	testPool   *pgxpool.Pool
	adminPool  *pgxpool.Pool
	schemaName string
	seq        atomic.Int64
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	testURL := os.Getenv("FCP_TEST_DATABASE_URL")
	if testURL == "" {
		testURL = "postgres://fcp:fcp_dev_password@127.0.0.1:5433/familycontrol"
	}
	schemaName = fmt.Sprintf("fcp_t%d", time.Now().UnixNano())

	var err error
	adminPool, err = db.NewPool(ctx, testURL, "public")
	if err != nil {
		fmt.Println("admin pool:", err)
		os.Exit(1)
	}
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+schemaName); err != nil {
		fmt.Println("create schema:", err)
		os.Exit(1)
	}
	testPool, err = db.NewPool(ctx, testURL, schemaName)
	if err != nil {
		fmt.Println("test pool:", err)
		os.Exit(1)
	}
	acq, err := testPool.Acquire(ctx)
	if err != nil {
		fmt.Println("acquire:", err)
		os.Exit(1)
	}
	if _, err := acq.Conn().Exec(ctx, `SET search_path TO `+schemaName); err != nil {
		fmt.Println("set search_path:", err)
		os.Exit(1)
	}
	if err := db.Migrate(ctx, acq.Conn(), ""); err != nil {
		fmt.Println("migrate:", err)
		os.Exit(1)
	}
	acq.Release()

	code := m.Run()

	_, _ = adminPool.Exec(ctx, `DROP SCHEMA `+schemaName+` CASCADE`)
	testPool.Close()
	adminPool.Close()
	os.Exit(code)
}

func testConfig(rateEnabled bool) *config.Config {
	return &config.Config{
		Env:              "test",
		HTTPAddr:         ":0",
		DatabaseURL:      "unused",
		SearchPath:       schemaName,
		AccessTokenTTL:   15 * time.Minute,
		RefreshTokenTTL:  24 * time.Hour,
		ConfirmationTTL:  15 * time.Minute,
		InvitationTTL:    24 * time.Hour,
		RateLimitEnabled: rateEnabled,
		MaxBodyBytes:     1 << 20,
		AuthLimit:        3,
		AuthWindow:       time.Minute,
		GeneralLimit:     1000,
		GeneralWindow:    time.Minute,
		PairingTTL:       10 * time.Minute,
		PairingMaxUses:   1,
		PairingPepper:    testPepper,
		// Dibuat tinggi pada test server umum; test rate limit khusus
		// memakai server sendiri dengan limit kecil agar deterministik.
		PairingMaxAttempts:  5,
		PairingRedeemLimit:  1000,
		PairingRedeemWindow: time.Minute,
		PairingCreateLimit:  1000,
		PairingCreateWindow: time.Minute,
	}
}

// testDeviceSvc menyimpan device.Service dari server test terakhir agar test bisa
// memanggil operasi tanpa transport HTTP secara langsung.
var testDeviceSvc *device.Service

// testPepper adalah pepper tetap khusus test. Nilainya bukan rahasia produksi:
// yang diuji adalah perilaku kode, bukan keamanan pepper itu sendiri.
const testPepper = "test-only-pairing-pepper-value"

func newTestServer(t *testing.T, rateEnabled bool, limiter ratelimit.Limiter) *httptest.Server {
	t.Helper()
	return buildTestServer(t, testConfig(rateEnabled), limiter)
}

// buildTestServer merakit server dari config yang sudah jadi, sehingga test
// dapatantuan override sebagian field config saja.
func buildTestServer(t *testing.T, cfg *config.Config, limiter ratelimit.Limiter) *httptest.Server {
	t.Helper()
	log := discardLogger()
	auditSvc := audit.NewService(testPool)
	resolver := authz.NewResolver(testPool)
	authnSvc := authn.NewService(testPool, authn.Opts{
		AccessTTL: cfg.AccessTokenTTL, RefreshTTL: cfg.RefreshTokenTTL,
	}, auditSvc)
	famSvc := family.NewService(testPool, resolver, family.Opts{
		InvitationTTL: cfg.InvitationTTL, ConfirmationTTL: cfg.ConfirmationTTL,
	}, auditSvc)
	deviceSvc, err := device.NewService(testPool, resolver, auditSvc, device.Opts{
		PairingTTL:  int64(cfg.PairingTTL.Seconds()),
		PairingUses: cfg.PairingMaxUses,
		Pepper:      []byte(cfg.PairingPepper),
		MaxAttempts: cfg.PairingMaxAttempts,
	})
	if err != nil {
		t.Fatalf("device service: %v", err)
	}
	// Disimpan supaya test bisa memanggil service secara langsung untuk operasi
	// yang belum punya transport HTTP (Authenticate — transport-nya Gateway).
	testDeviceSvc = deviceSvc
	srv := New(Deps{
		Config: cfg, Logger: log, Pool: testPool,
		Authn: authnSvc, Family: famSvc, Device: deviceSvc, Audit: auditSvc,
		Resolver: resolver, Limiter: limiter,
		Idempotency: idempotency.NewStore(testPool),
	})
	return httptest.NewServer(srv.Handler())
}

// newTestServerWithPairingLimits membuat test server dengan batas rate limit
// pairing yang ditentukan pemanggil, sehingga test rate limit pairing
// deterministik dan tidak bergantung setting global.
func newTestServerWithPairingLimits(t *testing.T, redeemLimit, createLimit int, window time.Duration) *httptest.Server {
	t.Helper()
	cfg := testConfig(true)
	cfg.PairingRedeemLimit = redeemLimit
	cfg.PairingRedeemWindow = window
	cfg.PairingCreateLimit = createLimit
	cfg.PairingCreateWindow = window
	// Autentikasi tidak boleh ikut membatasi test pairing.
	cfg.AuthLimit = 1000
	cfg.GeneralLimit = 100000
	return buildTestServer(t, cfg, ratelimit.NewMemory())
}

type client struct {
	t    *testing.T
	base string
	tok  string
}

func (c *client) do(method, path string, body any, hdr map[string]string) (int, []byte, http.Header) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		c.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.tok != "" {
		req.Header.Set("Authorization", "Bearer "+c.tok)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatalf("http do: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

// nextEmail menghasilkan email unik per panggilan.
//
// Pemisah "-" WAJIB ada. Tanpa itu, prefix "pair-outsider2" dengan penghitung
// 19 menghasilkan "pair-outsider219", yang sama dengan prefix
// "pair-outsider" dan penghitung 219. Tabrakan itu nyata terjadi dan muncul
// sebagai EMAIL_ALREADY_REGISTERED pada test yang tidak ada hubungannya,
// karena tidak ada paralelisme: hanya penghitung global yang bergeser melewati
// ambang tersebut.
func nextEmail(prefix string) string {
	return fmt.Sprintf("%s-%d@example.test", prefix, seq.Add(1))
}

type authResp struct {
	User struct {
		UserID string `json:"user_id"`
		Email  string `json:"email"`
	} `json:"user"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

func (c *client) register(email, password string) authResp {
	c.t.Helper()
	var out authResp
	status, body, _ := c.do(http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email": email, "password": password, "display_name": email,
	}, nil)
	if status != http.StatusCreated {
		c.t.Fatalf("register status=%d body=%s", status, body)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		c.t.Fatalf("unmarshal register: %v", err)
	}
	return out
}

func (c *client) registerTok(email string) string {
	c.t.Helper()
	out := c.register(email, "RahasiaKuat123!")
	c.tok = out.AccessToken
	return out.AccessToken
}

func problemCode(t *testing.T, body []byte) string {
	t.Helper()
	var p struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("unmarshal problem: %v (%s)", err, body)
	}
	return p.Code
}

func (c *client) mustStatus(status, want int, body []byte, label string) {
	c.t.Helper()
	if status != want {
		c.t.Fatalf("%s: status=%d want=%d body=%s", label, status, want, body)
	}
}

func TestAuthRegisterLoginMe(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	c := &client{t: t, base: ts.URL}

	email := nextEmail("auth")
	out := c.register(email, "RahasiaKuat123!")
	if out.User.UserID == "" || out.AccessToken == "" || out.RefreshToken == "" {
		t.Fatalf("respons register tidak lengkap: %+v", out)
	}

	// duplikat email
	status, body, _ := c.do(http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email": email, "password": "RahasiaKuat123!", "display_name": "dup",
	}, nil)
	c.mustStatus(status, http.StatusConflict, body, "register duplikat")
	if problemCode(t, body) != "EMAIL_ALREADY_REGISTERED" {
		t.Fatalf("kode: %s", problemCode(t, body))
	}

	// password salah
	status, body, _ = c.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email": email, "password": "SalahSekali123!",
	}, nil)
	c.mustStatus(status, http.StatusUnauthorized, body, "login salah")
	if problemCode(t, body) != "AUTH_INVALID_CREDENTIALS" {
		t.Fatalf("kode login salah: %s", problemCode(t, body))
	}

	// login benar
	status, body, _ = c.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email": email, "password": "RahasiaKuat123!",
	}, nil)
	c.mustStatus(status, http.StatusOK, body, "login")
	var login authResp
	if err := json.Unmarshal(body, &login); err != nil {
		t.Fatal(err)
	}
	c.tok = login.AccessToken

	// token sampah
	c.tok = "bukan-token"
	status, body, _ = c.do(http.MethodGet, "/api/v1/me", nil, nil)
	c.mustStatus(status, http.StatusUnauthorized, body, "token sampah")

	// tanpa token
	c.tok = ""
	status, body, _ = c.do(http.MethodGet, "/api/v1/me", nil, nil)
	c.mustStatus(status, http.StatusUnauthorized, body, "tanpa token")

	// /me valid
	c.tok = login.AccessToken
	status, body, _ = c.do(http.MethodGet, "/api/v1/me", nil, nil)
	c.mustStatus(status, http.StatusOK, body, "me")
	var me struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
		Families []any `json:"families"`
	}
	if err := json.Unmarshal(body, &me); err != nil {
		t.Fatal(err)
	}
	if me.User.Email != email || len(me.Families) != 0 {
		t.Fatalf("me: %+v", me)
	}
}

func TestFamilyDualConfirmationFlow(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	owner := &client{t: t, base: ts.URL}
	ownerEmail := nextEmail("owner")
	owner.registerTok(ownerEmail)

	// buat family
	var fam struct {
		FamilyID string `json:"family_id"`
	}
	status, body, _ := owner.do(http.MethodPost, "/api/v1/families", map[string]string{"name": "Keluarga Tes"}, nil)
	owner.mustStatus(status, http.StatusCreated, body, "create family")
	if err := json.Unmarshal(body, &fam); err != nil || fam.FamilyID == "" {
		t.Fatalf("family: %s", body)
	}
	familyPath := "/api/v1/family/" + fam.FamilyID

	// guardian & target daftar lalu diundang
	guardian := &client{t: t, base: ts.URL}
	gEmail := nextEmail("guardian")
	guardian.registerTok(gEmail)
	target := &client{t: t, base: ts.URL}
	tEmail := nextEmail("target")
	target.registerTok(tEmail)

	type inviteResp struct {
		Token string `json:"token"`
	}
	invite := func(email, role string) string {
		status, body, _ := owner.do(http.MethodPost, familyPath+"/invitations",
			map[string]string{"email": email, "role": role}, nil)
		owner.mustStatus(status, http.StatusCreated, body, "invite "+role)
		var ir inviteResp
		if err := json.Unmarshal(body, &ir); err != nil || ir.Token == "" {
			t.Fatalf("invite: %s", body)
		}
		return ir.Token
	}
	gTok := invite(gEmail, authz.RoleGuardian)
	tTok := invite(tEmail, authz.RoleAdultMember)

	// terima undangan
	type acceptResp struct {
		Family struct {
			Name string `json:"name"`
		} `json:"family"`
		Membership struct {
			Role string `json:"role"`
		} `json:"membership"`
	}
	accept := func(c *client, token string, ageBand string) {
		body := map[string]string{"token": token}
		if ageBand != "" {
			body["age_band"] = ageBand
		}
		status, resp, _ := c.do(http.MethodPost, "/api/v1/invitations/accept", body, nil)
		c.mustStatus(status, http.StatusOK, resp, "accept")
		var ar acceptResp
		if err := json.Unmarshal(resp, &ar); err != nil {
			t.Fatal(err)
		}
		if ar.Family.Name != "Keluarga Tes" || ar.Membership.Role == "" {
			t.Fatalf("accept: %s", resp)
		}
	}
	accept(guardian, gTok, "")
	accept(target, tTok, "ADULT")

	// daftar member
	status, body, _ = owner.do(http.MethodGet, familyPath+"/members", nil, nil)
	owner.mustStatus(status, http.StatusOK, body, "members")
	var members []struct {
		FamilyMemberID string `json:"family_member_id"`
		Email          string `json:"email"`
		Role           string `json:"role"`
	}
	if err := json.Unmarshal(body, &members); err != nil {
		t.Fatal(err)
	}
	if len(members) != 3 {
		t.Fatalf("jumlah member: %d (%s)", len(members), body)
	}
	var targetMemberID string
	for _, m := range members {
		if m.Email == tEmail {
			targetMemberID = m.FamilyMemberID
		}
	}
	if targetMemberID == "" {
		t.Fatal("member target tidak ditemukan")
	}

	// pemrakarsa mengusulkan perubahan peran target
	type confResp struct {
		ConfirmationID string `json:"confirmation_id"`
		Status         string `json:"status"`
		Kind           string `json:"kind"`
	}
	status, body, _ = owner.do(http.MethodPatch,
		familyPath+"/members/"+targetMemberID, map[string]string{"role": authz.RoleGuardian}, nil)
	owner.mustStatus(status, http.StatusAccepted, body, "usulkan role")
	var conf confResp
	if err := json.Unmarshal(body, &conf); err != nil {
		t.Fatal(err)
	}
	if conf.Status != "PENDING" || conf.Kind != "member_role_change" {
		t.Fatalf("confirmation: %+v", conf)
	}

	// pemrakarsa tidak boleh menyetujui sendiri
	status, body, _ = owner.do(http.MethodPost,
		familyPath+"/confirmations/"+conf.ConfirmationID, map[string]bool{"approved": true}, nil)
	owner.mustStatus(status, http.StatusForbidden, body, "self-approve")
	if problemCode(t, body) != "FORBIDDEN" {
		t.Fatalf("kode self-approve: %s", problemCode(t, body))
	}

	// guardian (bukan pemrakarsa/bukan target) menyetujui
	status, body, _ = guardian.do(http.MethodPost,
		familyPath+"/confirmations/"+conf.ConfirmationID, map[string]bool{"approved": true}, nil)
	guardian.mustStatus(status, http.StatusOK, body, "guardian approve")
	var done confResp
	if err := json.Unmarshal(body, &done); err != nil {
		t.Fatal(err)
	}
	if done.Status != "APPROVED" {
		t.Fatalf("status akhir: %s", done.Status)
	}

	// guardian sudah punya member:manage
	status, body, _ = guardian.do(http.MethodGet, familyPath+"/roles", nil, nil)
	guardian.mustStatus(status, http.StatusOK, body, "roles")
	var roles []struct {
		RoleKey     string   `json:"role_key"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(body, &roles); err != nil {
		t.Fatal(err)
	}
	for _, r := range roles {
		if r.RoleKey == authz.RoleGuardian {
			found := false
			for _, p := range r.Permissions {
				if p == authz.PermMemberManage {
					found = true
				}
			}
			if !found {
				t.Fatalf("GUARDIAN harus punya member:manage: %v", r.Permissions)
			}
		}
	}

	// konfirmasi kedua kali ditolak (sudah diproses)
	status, body, _ = owner.do(http.MethodPost,
		familyPath+"/confirmations/"+conf.ConfirmationID, map[string]bool{"approved": true}, nil)
	if status != http.StatusConflict && status != http.StatusForbidden {
		t.Fatalf("approve ulang: %d %s", status, body)
	}

	// audit tersimpan & chain integritas (hash chain tidak diekspos API;
	// verifikasi dilakukan via service langsung)
	status, body, _ = owner.do(http.MethodGet, familyPath+"/audit?limit=200", nil, nil)
	owner.mustStatus(status, http.StatusOK, body, "audit")
	var auditResp struct {
		Items []domain.AuditEntry `json:"items"`
	}
	if err := json.Unmarshal(body, &auditResp); err != nil {
		t.Fatal(err)
	}
	if len(auditResp.Items) < 5 {
		t.Fatalf("audit entry terlalu sedikit: %d", len(auditResp.Items))
	}
	rawEntries, err := audit.NewService(testPool).List(context.Background(), fam.FamilyID, "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(rawEntries)-1; i < j; i, j = i+1, j-1 {
		rawEntries[i], rawEntries[j] = rawEntries[j], rawEntries[i]
	}
	ok, badSeq := audit.VerifyChain(rawEntries)
	if !ok {
		for _, it := range rawEntries {
			t.Logf("entry seq=%d action=%s prev=%s... hash=%s...", it.Seq, it.Action,
				trunc(it.PrevHash), trunc(it.EntryHash))
		}
		t.Fatalf("hash chain rusak pada seq %d", badSeq)
	}
}

func TestCrossFamilyIsolation(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	a := &client{t: t, base: ts.URL}
	a.registerTok(nextEmail("familyA"))
	status, body, _ := a.do(http.MethodPost, "/api/v1/families", map[string]string{"name": "Fam A"}, nil)
	a.mustStatus(status, http.StatusCreated, body, "fam a")
	var famA struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body, &famA)

	b := &client{t: t, base: ts.URL}
	b.registerTok(nextEmail("familyB"))
	status, body, _ = b.do(http.MethodPost, "/api/v1/families", map[string]string{"name": "Fam B"}, nil)
	b.mustStatus(status, http.StatusCreated, body, "fam b")
	var famB struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body, &famB)

	// A mencoba akses family B: 404 (anti-enumeration), bukan 403
	status, body, _ = a.do(http.MethodGet, "/api/v1/family/"+famB.FamilyID, nil, nil)
	a.mustStatus(status, http.StatusNotFound, body, "IDOR get family")

	// A mencoba baca member family B
	status, body, _ = a.do(http.MethodGet, "/api/v1/family/"+famB.FamilyID+"/members", nil, nil)
	a.mustStatus(status, http.StatusNotFound, body, "IDOR members")

	// A mencoba baca audit family B
	status, body, _ = a.do(http.MethodGet, "/api/v1/family/"+famB.FamilyID+"/audit", nil, nil)
	a.mustStatus(status, http.StatusNotFound, body, "IDOR audit")

	// A mencoba ubah member family B (data B tidak ada di A) — 404 dulu
	status, body, _ = a.do(http.MethodPatch,
		"/api/v1/family/"+famB.FamilyID+"/members/"+famA.FamilyID,
		map[string]string{"role": authz.RoleGuardian}, nil)
	a.mustStatus(status, http.StatusNotFound, body, "IDOR patch member")

	// A tetap bisa akses family A sendiri
	status, body, _ = a.do(http.MethodGet, "/api/v1/family/"+famA.FamilyID, nil, nil)
	a.mustStatus(status, http.StatusOK, body, "fam a ok")
}

func TestForbiddenScopeForRestrictedMember(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	owner := &client{t: t, base: ts.URL}
	owner.registerTok(nextEmail("owner"))
	status, body, _ := owner.do(http.MethodPost, "/api/v1/families", map[string]string{"name": "Fam Scope"}, nil)
	owner.mustStatus(status, http.StatusCreated, body, "create")
	var fam struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body, &fam)
	famPath := "/api/v1/family/" + fam.FamilyID

	restricted := &client{t: t, base: ts.URL}
	rEmail := nextEmail("restricted")
	restricted.registerTok(rEmail)
	status, body, _ = owner.do(http.MethodPost, famPath+"/invitations",
		map[string]string{"email": rEmail, "role": authz.RoleRestrictedMember}, nil)
	owner.mustStatus(status, http.StatusCreated, body, "invite")
	var inv struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(body, &inv)
	status, body, _ = restricted.do(http.MethodPost, "/api/v1/invitations/accept",
		map[string]string{"token": inv.Token}, nil)
	restricted.mustStatus(status, http.StatusOK, body, "accept")

	// RESTRICTED_MEMBER: boleh lihat member (family:read)
	status, body, _ = restricted.do(http.MethodGet, famPath+"/members", nil, nil)
	restricted.mustStatus(status, http.StatusOK, body, "members ok")

	// tapi tidak boleh baca audit
	status, body, _ = restricted.do(http.MethodGet, famPath+"/audit", nil, nil)
	restricted.mustStatus(status, http.StatusForbidden, body, "audit forbidden")
	if problemCode(t, body) != "FORBIDDEN_SCOPE" {
		t.Fatalf("kode audit forbidden: %s", problemCode(t, body))
	}

	// dan tidak boleh membuat undangan
	status, body, _ = restricted.do(http.MethodPost, famPath+"/invitations",
		map[string]string{"email": nextEmail("x"), "role": authz.RoleAdultMember}, nil)
	restricted.mustStatus(status, http.StatusForbidden, body, "invite forbidden")
}

func TestRefreshRotationAndReuseDetection(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	c := &client{t: t, base: ts.URL}
	email := nextEmail("refresh")
	out := c.register(email, "RahasiaKuat123!")

	// refresh pertama
	status, body, _ := c.do(http.MethodPost, "/api/v1/auth/refresh",
		map[string]string{"refresh_token": out.RefreshToken}, nil)
	c.mustStatus(status, http.StatusOK, body, "refresh 1")
	var r1 authResp
	if err := json.Unmarshal(body, &r1); err != nil {
		t.Fatal(err)
	}

	// token lama dipakai ulang -> reuse detected
	status, body, _ = c.do(http.MethodPost, "/api/v1/auth/refresh",
		map[string]string{"refresh_token": out.RefreshToken}, nil)
	c.mustStatus(status, http.StatusUnauthorized, body, "reuse")
	if problemCode(t, body) != "AUTH_REFRESH_REUSED" {
		t.Fatalf("kode reuse: %s", problemCode(t, body))
	}

	// sesi dicabut -> token baru pun tak berlaku
	status, body, _ = c.do(http.MethodPost, "/api/v1/auth/refresh",
		map[string]string{"refresh_token": r1.RefreshToken}, nil)
	c.mustStatus(status, http.StatusUnauthorized, body, "sesi dicabut")
	if problemCode(t, body) != "AUTH_TOKEN_REVOKED" {
		t.Fatalf("kode sesi dicabut: %s", problemCode(t, body))
	}
}

func TestIdempotentCreateFamily(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	c := &client{t: t, base: ts.URL}
	c.registerTok(nextEmail("idem"))

	hdr := map[string]string{"Idempotency-Key": "fam-1"}
	status1, body1, _ := c.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "Idem"}, hdr)
	c.mustStatus(status1, http.StatusCreated, body1, "create 1")
	status2, body2, _ := c.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "Idem"}, hdr)
	c.mustStatus(status2, http.StatusCreated, body2, "create 2 (replay)")

	var f1, f2 struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body1, &f1)
	_ = json.Unmarshal(body2, &f2)
	if f1.FamilyID == "" || f1.FamilyID != f2.FamilyID {
		t.Fatalf("replay harus idempoten: %s vs %s", body1, body2)
	}

	// tanpa key -> family kedua sungguhan
	status3, body3, _ := c.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "Idem"}, nil)
	c.mustStatus(status3, http.StatusCreated, body3, "create 3")
	var f3 struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body3, &f3)
	if f3.FamilyID == f1.FamilyID {
		t.Fatal("tanpa key harus membuat family baru")
	}

	// key berbeda dengan body sama -> family baru (bukan replay)
	status4, body4, _ := c.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "Idem"}, map[string]string{"Idempotency-Key": "fam-2"})
	c.mustStatus(status4, http.StatusCreated, body4, "create 4")
	var f4 struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body4, &f4)
	if f4.FamilyID == f1.FamilyID {
		t.Fatal("key berbeda tidak boleh mereplay")
	}
}

func TestRateLimitAuth(t *testing.T) {
	ts := newTestServer(t, true, ratelimit.NewMemory()) // AuthLimit=3 per menit per IP
	defer ts.Close()
	c := &client{t: t, base: ts.URL}
	email := nextEmail("rl")
	c.register(email, "RahasiaKuat123!")

	// habiskan limit: register(1) + login(2) + login(3); login ke-4 => 429
	for i := 0; i < 2; i++ {
		status, body, _ := c.do(http.MethodPost, "/api/v1/auth/login",
			map[string]string{"email": email, "password": "RahasiaKuat123!"}, nil)
		if status != http.StatusOK {
			t.Fatalf("login ke-%d tak boleh diblokir dulu: %d %s", i+2, status, body)
		}
	}
	status, body, hdr := c.do(http.MethodPost, "/api/v1/auth/login",
		map[string]string{"email": email, "password": "RahasiaKuat123!"}, nil)
	if status != http.StatusTooManyRequests {
		t.Fatalf("status=%d want=429 body=%s", status, body)
	}
	if problemCode(t, body) != "RATE_LIMITED" {
		t.Fatalf("kode: %s", problemCode(t, body))
	}
	if hdr.Get("Retry-After") == "" {
		t.Fatal("429 wajib menyertakan Retry-After")
	}
}

func TestStrictJSONAndValidation(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	c := &client{t: t, base: ts.URL}
	c.registerTok(nextEmail("strict"))

	// field tak dikenal
	status, body, _ := c.do(http.MethodPost, "/api/v1/families",
		map[string]string{"name": "X", "extra": "1"}, nil)
	c.mustStatus(status, http.StatusBadRequest, body, "unknown field")
	if problemCode(t, body) != "VALIDATION_ERROR" {
		t.Fatalf("kode: %s", problemCode(t, body))
	}

	// body rusak
	req, _ := http.NewRequest(http.MethodPost, c.base+"/api/v1/families", bytes.NewReader([]byte("{bad")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("body rusak: %d %s", resp.StatusCode, b)
	}

	// password terlalu pendek
	status, body, _ = c.do(http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email": nextEmail("shortpw"), "password": "pendek", "display_name": "x",
	}, nil)
	c.mustStatus(status, http.StatusBadRequest, body, "password pendek")

	// role tidak valid pada undangan
	status, body, _ = c.do(http.MethodPost, "/api/v1/families", map[string]string{"name": "V"}, nil)
	c.mustStatus(status, http.StatusCreated, body, "fam v")
	var fam struct {
		FamilyID string `json:"family_id"`
	}
	_ = json.Unmarshal(body, &fam)
	status, body, _ = c.do(http.MethodPost, "/api/v1/family/"+fam.FamilyID+"/invitations",
		map[string]string{"email": nextEmail("badrole"), "role": "ADMIN"}, nil)
	c.mustStatus(status, http.StatusBadRequest, body, "role invalid")
}

func TestHealthzNoAuth(t *testing.T) {
	ts := newTestServer(t, false, ratelimit.NewMemory())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Fatal("wajib ada X-Request-Id")
	}
}

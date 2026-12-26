// Package authz: katalog permission (single source) & resolver RBAC.
// Enforcement selalu server-side (RULE 6 & 7); klaim dari klien tidak pernah dipercaya.
package authz

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Kunci permission (harus konsisten dengan seeds database).
const (
	PermFamilyRead     = "family:read"
	PermFamilyManage   = "family:manage"
	PermMemberInvite   = "member:invite"
	PermMemberManage   = "member:manage"
	PermSettingsManage = "settings:manage"
	PermAuditRead      = "audit:read"
	PermAccountSelf    = "acct:self"
)

// Kunci role sistem.
const (
	RoleOwner            = "OWNER"
	RoleGuardian         = "GUARDIAN"
	RoleAdultMember      = "ADULT_MEMBER"
	RoleRestrictedMember = "RESTRICTED_MEMBER"
)

// All returns seluruh kunci permission yang dikenal.
func All() []string {
	return []string{PermFamilyRead, PermFamilyManage, PermMemberInvite,
		PermMemberManage, PermSettingsManage, PermAuditRead, PermAccountSelf}
}

// AssignableRoles = role yang dapat di-assign ke member (bukan OWNER).
func AssignableRoles() []string {
	return []string{RoleGuardian, RoleAdultMember, RoleRestrictedMember}
}

// RoleInfo = definisi role + permission efektif.
type RoleInfo struct {
	RoleKey     string   `json:"role_key"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

// Membership adalah keanggotaan user di family.
type Membership struct {
	MemberID string
	UserID   string
	RoleKey  string
	Status   string
	AgeBand  string
}

// Resolver memuat hak efektif user pada family, dengan cache pendek.
type Resolver struct {
	pool  *pgxpool.Pool
	mu    sync.Mutex
	cache map[cacheKey]cacheVal
}

type cacheKey struct {
	userID, familyID string
}
type cacheVal struct {
	perms map[string]bool
	exp   time.Time
}

const cacheTTL = 30 * time.Second

// NewResolver membuat resolver RBAC.
func NewResolver(pool *pgxpool.Pool) *Resolver {
	return &Resolver{pool: pool, cache: map[cacheKey]cacheVal{}}
}

// Membership membaca keanggotaan user di family.
// Bukan anggota => error pgx.ErrNoRows (handler memetakan ke 404 agar tidak enumerate).
func (r *Resolver) Membership(ctx context.Context, userID, familyID string) (*Membership, error) {
	var m Membership
	err := r.pool.QueryRow(ctx, `
		SELECT family_member_id, user_id, role_key, status, age_band
		FROM family_members
		WHERE family_id = $1 AND user_id = $2 AND status = 'ACTIVE'`,
		familyID, userID).Scan(&m.MemberID, &m.UserID, &m.RoleKey, &m.Status, &m.AgeBand)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// Permissions mengembalikan set permission efektif user pada family (dengan cache).
// Jika bukan anggota, mengembalikan map kosong.
func (r *Resolver) Permissions(ctx context.Context, userID, familyID string) (map[string]bool, error) {
	key := cacheKey{userID, familyID}
	r.mu.Lock()
	if v, ok := r.cache[key]; ok && time.Now().Before(v.exp) {
		r.mu.Unlock()
		return v.perms, nil
	}
	r.mu.Unlock()

	rows, err := r.pool.Query(ctx, `
		SELECT rp.permission_key
		FROM family_members fm
		JOIN role_permissions rp ON rp.role_key = fm.role_key
		WHERE fm.family_id = $1 AND fm.user_id = $2 AND fm.status = 'ACTIVE'`,
		familyID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	perms := map[string]bool{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		perms[p] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.cache[key] = cacheVal{perms: perms, exp: time.Now().Add(cacheTTL)}
	r.mu.Unlock()
	return perms, nil
}

// InvalidateMembershipCache menghapus cache (dipanggil saat role berubah).
func (r *Resolver) InvalidateMembershipCache(userID, familyID string) {
	r.mu.Lock()
	delete(r.cache, cacheKey{userID, familyID})
	r.mu.Unlock()
}

// RolesWithPermissions mengambil daftar role sistem + permission efektif.
func (r *Resolver) RolesWithPermissions(ctx context.Context) ([]RoleInfo, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT r.role_key, r.name, r.description, rp.permission_key
		FROM roles r
		LEFT JOIN role_permissions rp ON rp.role_key = r.role_key
		WHERE r.is_system
		ORDER BY r.role_key, rp.permission_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RoleInfo
	byKey := map[string]int{}
	for rows.Next() {
		var (
			key, name, desc string
			perm            sql.NullString
		)
		if err := rows.Scan(&key, &name, &desc, &perm); err != nil {
			return nil, err
		}
		idx, ok := byKey[key]
		if !ok {
			idx = len(out)
			byKey[key] = idx
			out = append(out, RoleInfo{RoleKey: key, Name: name, Description: desc})
		}
		if perm.Valid {
			out[idx].Permissions = append(out[idx].Permissions, perm.String)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

package authz

import "testing"

func TestAssignableRolesExcludesOwner(t *testing.T) {
	roles := AssignableRoles()
	for _, r := range roles {
		if r == RoleOwner {
			t.Fatal("OWNER tidak boleh dapat di-assign ke member")
		}
	}
	if len(roles) != 3 {
		t.Fatalf("jumlah role assignable tak wajar: %d", len(roles))
	}
}

func TestAllPermissionsKnown(t *testing.T) {
	want := map[string]bool{
		PermFamilyRead: true, PermFamilyManage: true, PermMemberInvite: true,
		PermMemberManage: true, PermSettingsManage: true, PermAuditRead: true,
		PermAccountSelf: true,
	}
	all := All()
	if len(all) != len(want) {
		t.Fatalf("jumlah permission: got %d want %d", len(all), len(want))
	}
	for _, k := range all {
		if !want[k] {
			t.Fatalf("permission tak dikenal: %s", k)
		}
	}
}

export interface User {
  user_id: string;
  email: string;
  display_name: string;
  locale: string;
  status: string;
  created_at: string;
}

export interface Family {
  family_id: string;
  name: string;
  owner_user_id: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface FamilySummary extends Family {
  role: string;
}

export interface MeResp {
  user: User;
  families: FamilySummary[];
}

export interface Member {
  family_member_id: string;
  family_id: string;
  user_id: string;
  display_name?: string;
  email?: string;
  role: string;
  status: string;
  age_band: string;
  joined_at: string;
  updated_at: string;
}

export interface RoleInfo {
  role_key: string;
  name: string;
  description: string;
  permissions: string[];
}

export interface Invitation {
  invitation_id: string;
  family_id: string;
  invited_email: string;
  role: string;
  status: string;
  expires_at: string;
  created_at: string;
}

export interface InviteResult extends Invitation {
  token: string;
}

export interface Confirmation {
  confirmation_id: string;
  family_id: string;
  kind: string;
  status: string;
  expires_at: string;
  created_at: string;
  payload: Record<string, unknown>;
}

export interface AuditEntry {
  audit_id: string;
  family_id: string;
  actor_type: string;
  actor_id: string;
  action: string;
  category: string;
  target_type: string;
  target_id: string;
  result: string;
  request_id?: string;
  ip?: string;
  user_agent?: string;
  details: Record<string, unknown>;
  seq: number;
  created_at: string;
}

export interface FamilySettings {
  prefs: Record<string, unknown>;
  updated_at: string;
}

export interface AuthResp {
  user: User;
  access_token: string;
  refresh_token: string;
}

export interface Membership {
  role: string;
  status: string;
}

export interface FamilyDetail {
  family: Family;
  membership: Membership;
}

export interface AcceptResp {
  family: Family;
  membership: Membership;
}

export interface Problem {
  type?: string;
  status: number;
  title?: string;
  code: string;
  details?: Record<string, unknown>;
  request_id?: string;
}
-- 0001_init.sql — Family Control Platform, Phase 1: Family Core schema + seeds.
-- Forward-only. Do not edit after applied; add a new migration instead.

-- Roles (system-defined; key is primary identity)
CREATE TABLE roles (
    role_key    text PRIMARY KEY,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    is_system   boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO roles (role_key, name, description) VALUES
    ('OWNER',             'Owner',             'Memiliki kontrol tertinggi terhadap Family Space.'),
    ('GUARDIAN',          'Guardian',          'Anggota terpercaya yang dapat membantu mengelola perangkat berdasarkan permission.'),
    ('ADULT_MEMBER',      'Adult Member',      'Anggota keluarga dewasa dengan kontrol terhadap perangkatnya sendiri.'),
    ('RESTRICTED_MEMBER', 'Restricted Member', 'Anggota yang mendapatkan kontrol terbatas sesuai kebijakan keluarga.');

-- Permission catalog (Phase 1 subset; diperluas per fase)
CREATE TABLE permissions (
    permission_key text PRIMARY KEY,
    description    text NOT NULL DEFAULT '',
    category       text NOT NULL DEFAULT ''
);

INSERT INTO permissions (permission_key, description, category) VALUES
    ('family:read',     'Lihat detail & anggota family',                 'family'),
    ('family:manage',   'Ubah nama/status/setting family',               'family'),
    ('member:invite',   'Mengundang anggota',                            'member'),
    ('member:manage',   'Ubah peran/status anggota',                     'member'),
    ('settings:manage', 'Kelola pengaturan family',                      'settings'),
    ('audit:read',      'Lihat audit log',                               'audit'),
    ('acct:self',       'Mengelola profile/consent sendiri',             'account');

-- RBAC grants
CREATE TABLE role_permissions (
    role_key       text NOT NULL REFERENCES roles(role_key) ON DELETE CASCADE,
    permission_key text NOT NULL REFERENCES permissions(permission_key) ON DELETE CASCADE,
    PRIMARY KEY (role_key, permission_key)
);

INSERT INTO role_permissions (role_key, permission_key) VALUES
    ('OWNER',             'family:read'),     ('OWNER', 'family:manage'),
    ('OWNER',             'member:invite'),   ('OWNER', 'member:manage'),
    ('OWNER',             'settings:manage'), ('OWNER', 'audit:read'),
    ('OWNER',             'acct:self'),
    ('GUARDIAN',          'family:read'),     ('GUARDIAN', 'member:invite'),
    ('GUARDIAN',          'audit:read'),      ('GUARDIAN', 'acct:self'),
    ('ADULT_MEMBER',      'family:read'),     ('ADULT_MEMBER', 'acct:self'),
    ('RESTRICTED_MEMBER', 'family:read'),     ('RESTRICTED_MEMBER', 'acct:self');

-- Users
CREATE TABLE users (
    user_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email          text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 320),
    display_name   text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 120),
    password_hash  text NOT NULL,
    locale         text NOT NULL DEFAULT 'id',
    status         text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
    totp_enabled   boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    deleted_at     timestamptz
);

-- Families
CREATE TABLE families (
    family_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    owner_user_id uuid NOT NULL REFERENCES users(user_id),
    status        text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CLOSED')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- Family members. age_band adalah boundary consent (keputusan C2).
CREATE TABLE family_members (
    family_member_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id        uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    user_id          uuid NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role_key         text NOT NULL REFERENCES roles(role_key),
    status           text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PENDING', 'REMOVED')),
    age_band         text NOT NULL DEFAULT 'UNSPECIFIED' CHECK (age_band IN ('ADULT', 'MINOR', 'UNSPECIFIED')),
    joined_at        timestamptz NOT NULL DEFAULT now(),
    invited_by       uuid REFERENCES users(user_id),
    updated_by       uuid REFERENCES users(user_id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (family_id, user_id)
);
CREATE INDEX idx_family_members_user    ON family_members (user_id);
CREATE INDEX idx_family_members_family  ON family_members (family_id);

-- Family settings
CREATE TABLE family_settings (
    settings_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id   uuid NOT NULL UNIQUE REFERENCES families(family_id) ON DELETE CASCADE,
    prefs       jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Invitations
CREATE TABLE invitations (
    invitation_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id      uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    invited_email  text NOT NULL CHECK (invited_email = lower(invited_email)),
    role_key       text NOT NULL REFERENCES roles(role_key),
    token_hash     text NOT NULL UNIQUE,
    created_by     uuid REFERENCES users(user_id),
    expires_at     timestamptz NOT NULL,
    status         text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED')),
    used_at        timestamptz,
    revoked_at     timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_invitations_family ON invitations (family_id);

-- Auth sessions (access tokens; opaque, hashed)
CREATE TABLE auth_sessions (
    session_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           uuid NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    access_hash       text NOT NULL UNIQUE,
    access_expires_at timestamptz NOT NULL,
    ip                text,
    user_agent        text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    revoked_at        timestamptz
);
CREATE INDEX idx_auth_sessions_user ON auth_sessions (user_id);

-- Refresh tokens (rotation + reuse detection via chain)
CREATE TABLE refresh_tokens (
    token_id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          uuid NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    session_id       uuid REFERENCES auth_sessions(session_id) ON DELETE SET NULL,
    chain_id         uuid NOT NULL,
    parent_token_id  uuid REFERENCES refresh_tokens(token_id) ON DELETE SET NULL,
    token_hash       text NOT NULL UNIQUE,
    expires_at       timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    replaced_at      timestamptz,
    revoked_at       timestamptz
);
CREATE INDEX idx_refresh_tokens_chain ON refresh_tokens (chain_id);
CREATE INDEX idx_refresh_tokens_user  ON refresh_tokens (user_id);

-- Confirmations (dual confirmation / approval flow, keputusan B4)
CREATE TABLE confirmations (
    confirmation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id       uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('member_role_change')),
    payload         jsonb NOT NULL,
    status          text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
    expires_at      timestamptz NOT NULL,
    actor_user_id   uuid NOT NULL REFERENCES users(user_id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz,
    completed_by    uuid REFERENCES users(user_id)
);
CREATE INDEX idx_confirmations_family ON confirmations (family_id);

-- Idempotency registry (opt-in via Idempotency-Key header)
CREATE TABLE idempotency_keys (
    idempotency_key text NOT NULL,
    actor_key       text NOT NULL,
    request_hash    text NOT NULL,
    response_status integer NOT NULL,
    response_body   jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL DEFAULT now() + interval '24 hours',
    PRIMARY KEY (idempotency_key, actor_key)
);

-- ============================================================================
-- Audit log: append-only, hash chained, partitioned monthly (auto-create).
-- ============================================================================
-- family_id NULL untuk event tanpa family (register/login/security global).
CREATE TABLE audit_logs (
    audit_id     uuid NOT NULL DEFAULT gen_random_uuid(),
    family_id    uuid,
    actor_type   text NOT NULL CHECK (actor_type IN ('USER', 'DEVICE', 'SYSTEM')),
    actor_id     text NOT NULL,
    action       text NOT NULL CHECK (length(action) BETWEEN 1 AND 128),
    category     text NOT NULL CHECK (category IN ('activity', 'security', 'member', 'device', 'policy', 'assist')),
    target_type  text NOT NULL,
    target_id    text NOT NULL,
    result       text NOT NULL CHECK (result IN ('SUCCESS', 'DENIED', 'FAILED')),
    request_id   text,
    ip           text,
    user_agent   text,
    details      jsonb NOT NULL DEFAULT '{}'::jsonb,
    seq          bigint NOT NULL,
    prev_hash    text NOT NULL,
    entry_hash   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (audit_id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE audit_logs_default PARTITION OF audit_logs DEFAULT;

CREATE OR REPLACE FUNCTION audit_logs_auto_partition() RETURNS trigger AS $$
DECLARE
    part_date  date := date_trunc('month', NEW.created_at)::date;
    part_name  text := 'audit_logs_' || to_char(NEW.created_at, 'YYYY_MM');
    cur_schema text;
BEGIN
    SELECT current_schema() INTO cur_schema;
    IF NOT EXISTS (
        SELECT 1 FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relname = part_name AND n.nspname = cur_schema
    ) THEN
        BEGIN
            EXECUTE format(
                'CREATE TABLE %I PARTITION OF audit_logs FOR VALUES FROM (%L) TO (%L)',
                part_name, part_date, part_date + interval '1 month'
            );
        EXCEPTION WHEN duplicate_table THEN
            NULL; -- already created by concurrent caller
        END;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_logs_insert
    BEFORE INSERT ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION audit_logs_auto_partition();

CREATE INDEX idx_audit_family_seq    ON audit_logs (family_id, seq DESC);
CREATE INDEX idx_audit_family_time   ON audit_logs (family_id, created_at DESC);
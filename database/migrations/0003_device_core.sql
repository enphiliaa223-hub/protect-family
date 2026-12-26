-- 0003_device_core.sql — Device domain foundation (Phase 2 Step 1).
-- Additive, forward-only. Idempotent identity: key/pairing is one-time.
-- Trust state MESIN terpisah dari koneksi (device-lifecycle.md: RULE 4).

-- ============================================================================
-- Permission catalog: device + group (hibah menuai sesuai matrix permissions.md).
-- ============================================================================
INSERT INTO permissions (permission_key, description, category) VALUES
    ('device:read',       'Lihat detail & status device',              'device'),
    ('device:pair',       'Buat sesi pairing / bootstrap device',      'device'),
    ('device:control',    'Kirim instruksi & kontrol realtime device', 'device'),
    ('device:suspend',    'Suspensi device',                           'device'),
    ('device:unsuspend',  'Restore device dari suspensi',              'device'),
    ('device:revoke',     'Revoke device',                             'device'),
    ('device:history',    'Lihat event/riwayat device',                'device'),
    ('device:transfer',   'Transfer device antar family',              'device'),
    ('group:manage',      'Kelola device group',                       'device'),
    ('pairing:approve',   'Approve sesi pairing (dual-confirmation)',  'device')
ON CONFLICT (permission_key) DO NOTHING;

-- RBAC grants (matrix permissions.md §7)
INSERT INTO role_permissions (role_key, permission_key) VALUES
    -- OWNER: penuh
    ('OWNER', 'device:read'),    ('OWNER', 'device:pair'),    ('OWNER', 'device:control'),
    ('OWNER', 'device:suspend'), ('OWNER', 'device:unsuspend'), ('OWNER', 'device:revoke'),
    ('OWNER', 'device:history'), ('OWNER', 'device:transfer'), ('OWNER', 'group:manage'),
    ('OWNER', 'pairing:approve'),
    -- GUARDIAN: tanpa transfer
    ('GUARDIAN', 'device:read'), ('GUARDIAN', 'device:pair'), ('GUARDIAN', 'device:control'),
    ('GUARDIAN', 'device:suspend'), ('GUARDIAN', 'device:unsuspend'), ('GUARDIAN', 'device:revoke'),
    ('GUARDIAN', 'device:history'), ('GUARDIAN', 'group:manage'), ('GUARDIAN', 'pairing:approve'),
    -- ADULT_MEMBER: scope "own" (device miliknya) — resolusi di service/authz, bukan seed
    ('ADULT_MEMBER', 'device:read'), ('ADULT_MEMBER', 'device:control'), ('ADULT_MEMBER', 'device:history')
ON CONFLICT (role_key, permission_key) DO NOTHING;

-- ============================================================================
-- Devices
-- trust_status = derajat kepercayaan (state machine terpisah dari koneksi).
-- connection status (ONLINE/OFFLINE) TIDAK disimpan sebagai trust mutation.
-- ============================================================================
CREATE TABLE devices (
    device_id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id         uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    owner_user_id     uuid REFERENCES users(user_id) ON DELETE SET NULL,
    name              text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    platform          text NOT NULL CHECK (platform IN ('ANDROID','IOS','WINDOWS','MACOS','LINUX','OTHER')),
    os_version        text NOT NULL DEFAULT '',
    agent_version     text NOT NULL DEFAULT '',
    model             text NOT NULL DEFAULT '',
    trust_status      text NOT NULL DEFAULT 'UNKNOWN' CHECK (trust_status IN ('UNKNOWN','PENDING','TRUSTED','SUSPENDED','REJECTED','REVOKED')),
    connection_status text NOT NULL DEFAULT 'OFFLINE' CHECK (connection_status IN ('ONLINE','OFFLINE')),
    enrolled_at       timestamptz,
    last_seen_at      timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    revoked_at        timestamptz,
    revoke_reason     text NOT NULL DEFAULT ''
);
CREATE INDEX idx_devices_family ON devices (family_id);
CREATE INDEX idx_devices_owner  ON devices (owner_user_id);

-- ============================================================================
-- Device credentials (X509 / pinned key). Satu active credential per device.
-- ============================================================================
CREATE TABLE device_credentials (
    credential_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id       uuid NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    credential_type text NOT NULL CHECK (credential_type IN ('X509','KEY_PIN')),
    public_key_pem  text NOT NULL,
    fingerprint     text NOT NULL UNIQUE,
    key_id          text NOT NULL DEFAULT '',
    issued_at       timestamptz NOT NULL DEFAULT now(),
    not_after       timestamptz,
    revoked_at      timestamptz,
    revoke_reason   text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_device_credentials_device ON device_credentials (device_id);

-- ============================================================================
-- Pairing sessions: one-time, code disimpan HANYA sebagai hash (SHA-256).
-- max_uses = 1 (pairing.md). Trust BUKAN koneksi (device-lifecycle.md).
-- ============================================================================
CREATE TABLE pairing_sessions (
    pairing_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id         uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    created_by        uuid NOT NULL REFERENCES users(user_id),
    code_hash         text NOT NULL,
    expires_at        timestamptz NOT NULL,
    max_uses          int  NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
    used_at           timestamptz,
    revoked_at        timestamptz,
    status            text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','USED','REVOKED','EXPIRED')),
    enrolled_device_id uuid REFERENCES devices(device_id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_pairing_sessions_family ON pairing_sessions (family_id);
CREATE INDEX idx_pairing_sessions_status ON pairing_sessions (status, expires_at);

-- ============================================================================
-- Device groups (cakupan policy/instruksi, opsional di awal).
-- ============================================================================
CREATE TABLE device_groups (
    group_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id   uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    color       text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (family_id, name)
);
CREATE TABLE device_group_members (
    group_id   uuid NOT NULL REFERENCES device_groups(group_id) ON DELETE CASCADE,
    device_id  uuid NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, device_id)
);
CREATE INDEX idx_dev_group_members_device ON device_group_members (device_id);

-- ============================================================================
-- Device events: append-only, partisi bulanan (seperti audit_logs).
-- Partisi dibuat upfront + DEFAULT; TANPA trigger auto-partition (0002 fix).
-- ============================================================================
CREATE TABLE device_events (
    event_id    uuid NOT NULL DEFAULT gen_random_uuid(),
    device_id   uuid NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    family_id   uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    event_type  text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 64),
    payload     jsonb NOT NULL DEFAULT '{}'::jsonb,
    seq         bigint NOT NULL DEFAULT 0,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE TABLE device_events_default PARTITION OF device_events DEFAULT;

DO $$
DECLARE
    d date := date_trunc('month', now())::date;
BEGIN
    FOR i IN 0..18 LOOP
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF device_events FOR VALUES FROM (%L) TO (%L)',
            'device_events_' || to_char(d, 'YYYY_MM'),
            d, d + interval '1 month');
        d := d + interval '1 month';
    END LOOP;
END $$;

CREATE INDEX idx_device_events_device_time ON device_events (device_id, occurred_at DESC);
CREATE INDEX idx_device_events_family_time ON device_events (family_id, occurred_at DESC);

-- ============================================================================
-- Device sessions (koneksi gateway WSS; terpisah dari trust status).
-- ============================================================================
CREATE TABLE device_sessions (
    session_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id       uuid NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    family_id       uuid NOT NULL REFERENCES families(family_id) ON DELETE CASCADE,
    connected_at    timestamptz NOT NULL DEFAULT now(),
    disconnected_at timestamptz,
    reason          text NOT NULL DEFAULT '',
    peer_info       jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_device_sessions_device ON device_sessions (device_id, connected_at DESC);

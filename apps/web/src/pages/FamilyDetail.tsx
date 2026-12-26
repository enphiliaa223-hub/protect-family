import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/client';
import { Empty, ErrorBox, errorText, Field, Loading, StatusPill } from '@/components/ui';
import { setLocale } from '@/i18n';
import type {
  AuditEntry,
  Confirmation,
  Family,
  FamilySettings,
  Member,
  RoleInfo,
} from '@/types';

type Tab = 'members' | 'roles' | 'requests' | 'audit' | 'settings';

export default function FamilyDetailPage() {
  const { familyId = '' } = useParams();
  return <FamilyDetail familyId={familyId} />;
}

function FamilyDetail({ familyId }: { familyId: string }) {
  const { t } = useTranslation();
  const [tab, setTab] = useState<Tab>('members');
  const [family, setFamily] = useState<Family | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadDetail() {
    const res = await api.get<{ family: Family; membership: { role: string; status: string } }>(
      `/family/${familyId}`,
    );
    if (res.ok && res.data) {
      setFamily(res.data.family);
      setRole(res.data.membership.role);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  useEffect(() => {
    setError(null);
    void loadDetail();
  }, [familyId]);

  if (error) {
    return <ErrorBox>{error}</ErrorBox>;
  }
  if (!family || role === null) {
    return <Loading />;
  }
  const canManage = role === 'OWNER' || role === 'GUARDIAN';

  return (
    <div>
      <h1>{family.name}</h1>
      <p className="muted">
        {t('families.role')}: {role}
      </p>
      <nav className="tabs">
        {(['members', 'roles', 'requests', 'audit', 'settings'] as Tab[]).map((k) => (
          <button
            key={k}
            className={tab === k ? 'active' : ''}
            onClick={() => setTab(k)}
            type="button"
          >
            {t(`family.tabs.${k}`)}
          </button>
        ))}
      </nav>
      {tab === 'members' && <Members familyId={familyId} canManage={canManage} />}
      {tab === 'roles' && <Roles familyId={familyId} />}
      {tab === 'requests' && <Requests familyId={familyId} canManage={canManage} />}
      {tab === 'audit' && <Audit familyId={familyId} />}
      {tab === 'settings' && <Settings familyId={familyId} />}
    </div>
  );
}

function Members({ familyId, canManage }: { familyId: string; canManage: boolean }) {
  const { t } = useTranslation();
  const [members, setMembers] = useState<Member[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [email, setEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('ADULT');
  const [busy, setBusy] = useState(false);
  const [proposing, setProposing] = useState<{ memberId: string; role: string } | null>(null);

  const load = useCallback(async () => {
    const res = await api.get<Member[]>(`/family/${familyId}/members`);
    if (res.ok && res.data) {
      setMembers(res.data);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }, [familyId, t]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onInvite(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const res = await api.post(`/family/${familyId}/invitations`, { email, role: inviteRole });
    setBusy(false);
    if (res.ok) {
      setEmail('');
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  async function onPropose(memberId: string, role: string) {
    setError(null);
    const res = await api.patch(`/family/${familyId}/members/${memberId}`, { role });
    if (res.ok) {
      setProposing(null);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  return (
    <div>
      {error && <ErrorBox>{error}</ErrorBox>}
      {members === null ? (
        <Loading />
      ) : members.length === 0 ? (
        <Empty>{t('members.noMembers')}</Empty>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>{t('members.name')}</th>
              <th>{t('members.email')}</th>
              <th>{t('members.role')}</th>
              <th>{t('members.status')}</th>
              <th>{t('members.ageBand')}</th>
              {canManage && <th>{t('members.changeRole')}</th>}
            </tr>
          </thead>
          <tbody>
            {members.map((m) => (
              <tr key={m.family_member_id}>
                <td>{m.display_name || '—'}</td>
                <td>{m.email || '—'}</td>
                <td>{m.role}</td>
                <td>
                  <StatusPill status={m.status} />
                </td>
                <td>{m.age_band}</td>
                {canManage && (
                  <td>
                    {m.role === 'OWNER' || m.status !== 'ACTIVE' ? (
                      <span className="muted">—</span>
                    ) : proposing?.memberId === m.family_member_id ? (
                      <form
                        className="row-form inline"
                        onSubmit={(e) => {
                          e.preventDefault();
                          void onPropose(m.family_member_id, proposing.role);
                        }}
                      >
                        <select
                          value={proposing.role}
                          onChange={(e) =>
                            setProposing({ memberId: m.family_member_id, role: e.target.value })
                          }
                        >
                          <option value="ADULT">ADULT</option>
                          <option value="GUARDIAN">GUARDIAN</option>
                        </select>
                        <button type="submit">{t('members.propose')}</button>
                        <button
                          type="button"
                          className="danger"
                          onClick={() => setProposing(null)}
                        >
                          {t('action.cancel')}
                        </button>
                      </form>
                    ) : (
                      <button
                        type="button"
                        onClick={() =>
                          setProposing({ memberId: m.family_member_id, role: m.role })
                        }
                      >
                        {t('members.changeRole')}
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage && (
        <form className="card row-form" onSubmit={onInvite}>
          <Field label={t('members.inviteEmail')}>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              autoComplete="off"
            />
          </Field>
          <Field label={t('members.role')}>
            <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
              <option value="ADULT">ADULT</option>
              <option value="GUARDIAN">GUARDIAN</option>
            </select>
          </Field>
          <button type="submit" disabled={busy}>
            {t('members.invite')}
          </button>
        </form>
      )}
    </div>
  );
}

function Roles({ familyId }: { familyId: string }) {
  const { t } = useTranslation();
  const [roles, setRoles] = useState<RoleInfo[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      const res = await api.get<RoleInfo[]>(`/family/${familyId}/roles`);
      if (cancelled) {
        return;
      }
      if (res.ok && res.data) {
        setRoles(res.data);
      } else {
        setError(errorText(res.problem?.code, t));
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [familyId, t]);

  if (error) {
    return <ErrorBox>{error}</ErrorBox>;
  }
  if (roles === null) {
    return <Loading />;
  }
  return (
    <div>
      <h2>{t('roles.title')}</h2>
      {roles.map((r) => (
        <div className="card" key={r.role_key}>
          <h3>
            {r.name} <span className="muted">({r.role_key})</span>
          </h3>
          <p className="muted">{r.description}</p>
          {r.permissions.length === 0 ? (
            <p className="muted">{t('roles.noPermissions')}</p>
          ) : (
            <ul className="list compact">
              {r.permissions.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}

function Requests({ familyId, canManage }: { familyId: string; canManage: boolean }) {
  const { t } = useTranslation();
  const [reqs, setReqs] = useState<Confirmation[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await api.get<Confirmation[]>(`/family/${familyId}/confirmations?status=PENDING`);
    if (res.ok && res.data) {
      setReqs(res.data);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }, [familyId, t]);

  useEffect(() => {
    void load();
  }, [load]);

  async function act(id: string, approved: boolean) {
    setError(null);
    const res = await api.patch(`/family/${familyId}/confirmations/${id}`, { approved });
    if (res.ok) {
      void load();
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  return (
    <div>
      <h2>{t('requests.title')}</h2>
      {error && <ErrorBox>{error}</ErrorBox>}
      {reqs === null ? (
        <Loading />
      ) : reqs.length === 0 ? (
        <Empty>{t('requests.empty')}</Empty>
      ) : (
        <ul className="list">
          {reqs.map((c) => (
            <li key={c.confirmation_id}>
              <div>
                <strong>{c.kind}</strong>{' '}
                {String(c.payload.from_role ?? '')} → {String(c.payload.to_role ?? '')}{' '}
                <span className="muted">({String(c.payload.display_name ?? c.payload.user_id ?? '')})</span>
              </div>
              <div className="muted">
                {t('requests.created')}: {new Date(c.created_at).toLocaleString()}
              </div>
              {canManage && (
                <div className="row-actions">
                  <button type="button" onClick={() => act(c.confirmation_id, true)}>
                    {t('requests.approve')}
                  </button>
                  <button type="button" className="danger" onClick={() => act(c.confirmation_id, false)}>
                    {t('requests.reject')}
                  </button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Audit({ familyId }: { familyId: string }) {
  const { t } = useTranslation();
  const categories = ['activity', 'security', 'member', 'device', 'policy', 'assist'];
  const [category, setCategory] = useState('');
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (cat: string) => {
    const q = cat ? `?category=${encodeURIComponent(cat)}` : '';
    const res = await api.get<{ items: AuditEntry[] }>(`/family/${familyId}/audit${q}`);
    if (res.ok && res.data) {
      setEntries(res.data.items);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }, [familyId, t]);

  useEffect(() => {
    void load(category);
  }, [load, category]);

  return (
    <div>
      <h2>{t('audit.title')}</h2>
      <label className="field inline">
        <span>{t('audit.category')}</span>
        <select value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">{t('audit.allCategories')}</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </label>
      {error && <ErrorBox>{error}</ErrorBox>}
      {entries === null ? (
        <Loading />
      ) : entries.length === 0 ? (
        <Empty>{t('audit.noEntries')}</Empty>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>seq</th>
              <th>{t('audit.action')}</th>
              <th>{t('audit.category')}</th>
              <th>{t('audit.actor')}</th>
              <th>{t('audit.result')}</th>
              <th>{t('audit.time')}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.audit_id}>
                <td>{e.seq}</td>
                <td>{e.action}</td>
                <td>{e.category}</td>
                <td>{e.actor_id}</td>
                <td>
                  <StatusPill status={e.result} />
                </td>
                <td>{new Date(e.created_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Settings({ familyId }: { familyId: string }) {
  const { t } = useTranslation();
  const [settings, setSettings] = useState<FamilySettings | null>(null);
  const [language, setLanguage] = useState('id');
  const [timezone, setTimezone] = useState('UTC');
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      const res = await api.get<FamilySettings>(`/family/${familyId}/settings`);
      if (cancelled) {
        return;
      }
      if (res.ok && res.data) {
        setSettings(res.data);
        const prefs = res.data.prefs as { language?: string; timezone?: string };
        if (prefs.language) {
          setLanguage(prefs.language);
        }
        if (prefs.timezone) {
          setTimezone(prefs.timezone);
        }
      } else {
        setError(errorText(res.problem?.code, t));
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [familyId, t]);

  async function onSave(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSaved(false);
    const res = await api.patch(`/family/${familyId}/settings`, {
      prefs: { language, timezone },
    });
    if (res.ok) {
      setSaved(true);
      setLocale(language);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  if (error) {
    return <ErrorBox>{error}</ErrorBox>;
  }
  if (settings === null) {
    return <Loading />;
  }
  return (
    <form className="card" onSubmit={onSave}>
      <Field label={t('settings.language')}>
        <select value={language} onChange={(e) => setLanguage(e.target.value)}>
          <option value="id">Bahasa Indonesia</option>
          <option value="en">English</option>
        </select>
      </Field>
      <Field label={t('settings.timezone')}>
        <select value={timezone} onChange={(e) => setTimezone(e.target.value)}>
          <option value="UTC">UTC</option>
          <option value="Asia/Jakarta">Asia/Jakarta (WIB)</option>
          <option value="Asia/Makassar">Asia/Makassar (WITA)</option>
          <option value="Asia/Jayapura">Asia/Jayapura (WIT)</option>
        </select>
      </Field>
      {saved && <p className="ok">{t('settings.saved')}</p>}
      <button type="submit">{t('settings.save')}</button>
    </form>
  );
}
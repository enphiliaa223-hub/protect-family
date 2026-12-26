import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/client';
import { Empty, ErrorBox, errorText, Field, Loading } from '@/components/ui';
import type { FamilySummary } from '@/types';

export default function FamiliesPage() {
  const { t } = useTranslation();
  const [families, setFamilies] = useState<FamilySummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);

  async function load() {
    const res = await api.get<FamilySummary[]>('/families');
    if (res.ok && res.data) {
      setFamilies(res.data);
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function onCreate(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const res = await api.post<FamilySummary>('/families', { name });
    setBusy(false);
    if (res.ok && res.data) {
      setFamilies((prev) => [...(prev ?? []), res.data!]);
      setName('');
    } else {
      setError(errorText(res.problem?.code, t));
    }
  }

  return (
    <div>
      <h1>{t('families.title')}</h1>
      {error && <ErrorBox>{error}</ErrorBox>}
      {families === null ? (
        <Loading />
      ) : families.length === 0 ? (
        <Empty>{t('families.empty')}</Empty>
      ) : (
        <ul className="list">
          {families.map((f) => (
            <li key={f.family_id}>
              <Link to={`/family/${f.family_id}`}>
                <span className="row-title">{f.name}</span>
                <span className="muted">
                  {t('families.role')}: {f.role}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      <form className="card row-form" onSubmit={onCreate}>
        <Field label={t('families.name')}>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('families.namePlaceholder')}
            required
          />
        </Field>
        <button type="submit" disabled={busy}>
          {t('families.create')}
        </button>
      </form>
    </div>
  );
}
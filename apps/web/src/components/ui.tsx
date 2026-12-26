import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

export function Loading() {
  const { t } = useTranslation();
  return <div className="state">{t('state.loading')}</div>;
}

export function ErrorBox({ children }: { children: ReactNode }) {
  return <div className="error">{children}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

export function StatusPill({ status }: { status: string }) {
  return <span className={`pill pill-${status.toLowerCase()}`}>{status.toLowerCase()}</span>;
}

export function errorText(code: string | undefined, t: (k: string) => string) {
  if (!code) {
    return t('state.error');
  }
  const key = `errors.${code}`;
  const text = t(key);
  return text === key ? t('state.error') : text;
}
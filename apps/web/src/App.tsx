import { type ReactNode } from 'react';
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { AuthProvider, useAuth } from '@/auth';
import { Loading } from '@/components/ui';
import { setLocale } from '@/i18n';
import i18n from '@/i18n';
import FamiliesPage from '@/pages/Families';
import FamilyDetailPage from '@/pages/FamilyDetail';
import LoginPage from '@/pages/Login';
import RegisterPage from '@/pages/Register';

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route
            element={
              <ProtectedLayout>
                <Routes>
                  <Route path="/" element={<FamiliesPage />} />
                  <Route path="/family/:familyId" element={<FamilyDetailPage />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </ProtectedLayout>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

function ProtectedLayout({ children }: { children: ReactNode }) {
  const { user, ready, logout } = useAuth();
  const { t } = useTranslation();

  if (!ready) {
    return <Loading />;
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return (
    <div className="app">
      <header className="topbar">
        <Link to="/" className="brand">
          {t('app.name')}
        </Link>
        <nav className="topnav">
          <Link to="/">{t('nav.families')}</Link>
          <select
            aria-label={t('settings.language')}
            value={i18n.language}
            onChange={(e) => setLocale(e.target.value)}
          >
            <option value="id">ID</option>
            <option value="en">EN</option>
          </select>
          <span className="muted">{user.display_name}</span>
          <button type="button" onClick={() => void logout()}>
            {t('nav.logout')}
          </button>
        </nav>
      </header>
      <main className="content">{children}</main>
    </div>
  );
}
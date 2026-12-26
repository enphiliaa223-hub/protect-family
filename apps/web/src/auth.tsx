import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import { api, clearTokens, fetchMe, hasSession, setTokens } from '@/api/client';
import type { AuthResp, User } from '@/types';

interface AuthCtx {
  user: User | null;
  ready: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, displayName: string) => Promise<void>;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthCtx>({
  user: null,
  ready: false,
  login: async () => {},
  register: async () => {},
  logout: async () => {},
});

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      if (!hasSession()) {
        setReady(true);
        return;
      }
      const res = await fetchMe();
      if (cancelled) {
        return;
      }
      if (res.ok && res.data) {
        setUser(res.data);
      } else {
        clearTokens();
      }
      setReady(true);
    }
    void bootstrap();
    const onUnauthorized = () => setUser(null);
    window.addEventListener('fcp:unauthorized', onUnauthorized);
    return () => {
      cancelled = true;
      window.removeEventListener('fcp:unauthorized', onUnauthorized);
    };
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const res = await api.post<AuthResp>('/auth/login', { email, password });
    if (!res.ok || !res.data) {
      throw new Error(res.problem?.code ?? 'AUTH_INVALID_CREDENTIALS');
    }
    setTokens(res.data.access_token, res.data.refresh_token);
    setUser(res.data.user);
  }, []);

  const register = useCallback(async (email: string, password: string, displayName: string) => {
    const res = await api.post<AuthResp>('/auth/register', {
      email,
      password,
      display_name: displayName,
    });
    if (!res.ok || !res.data) {
      throw new Error(res.problem?.code ?? 'VALIDATION_ERROR');
    }
    setTokens(res.data.access_token, res.data.refresh_token);
    setUser(res.data.user);
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout', {});
    } catch {
      // abaikan
    }
    clearTokens();
    setUser(null);
  }, []);

  return <Ctx.Provider value={{ user, ready, login, register, logout }}>{children}</Ctx.Provider>;
}

export function useAuth() {
  return useContext(Ctx);
}
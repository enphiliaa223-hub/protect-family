import type { AuthResp, Problem, User } from '@/types';

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? '/api/v1';

const ACCESS_KEY = 'fcp_access';
const REFRESH_KEY = 'fcp_refresh';

let access: string | null = localStorage.getItem(ACCESS_KEY);
let refresh: string | null = localStorage.getItem(REFRESH_KEY);

export interface ApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  problem?: Problem;
}

export class ApiError extends Error {
  status: number;
  code: string;
  details?: Record<string, unknown>;
  constructor(problem: Problem) {
    super(problem.title ?? problem.code);
    this.status = problem.status;
    this.code = problem.code;
    this.details = problem.details;
  }
}

export function setTokens(a: string, r: string) {
  access = a;
  refresh = r;
  localStorage.setItem(ACCESS_KEY, a);
  localStorage.setItem(REFRESH_KEY, r);
}

export function clearTokens() {
  access = null;
  refresh = null;
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

export function hasSession() {
  return access !== null && refresh !== null;
}

async function refreshTokens(): Promise<boolean> {
  if (!refresh) {
    return false;
  }
  try {
    const res = await fetch(`${BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ refresh_token: refresh }),
    });
    const json = (await res.json()) as AuthResp | Problem;
    if (!res.ok || 'code' in json) {
      clearTokens();
      return false;
    }
    setTokens(json.access_token, json.refresh_token);
    return true;
  } catch {
    clearTokens();
    return false;
  }
}

let refreshing: Promise<boolean> | null = null;

async function perform<T>(
  method: string,
  path: string,
  body?: unknown,
  retried = false,
): Promise<ApiResult<T>> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  if (access) {
    headers.authorization = `Bearer ${access}`;
  }
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    return { ok: false, status: 0, problem: { status: 0, code: 'NETWORK_ERROR' } };
  }

  let json: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }

  if (res.status === 401 && isAuthProblem(json) && !retried) {
    if (!refreshing) {
      refreshing = refreshTokens().finally(() => {
        refreshing = null;
      });
    }
    const ok = await refreshing;
    if (ok) {
      return perform<T>(method, path, body, true);
    }
    window.dispatchEvent(new Event('fcp:unauthorized'));
    return { ok: false, status: 401, problem: json as Problem | undefined };
  }

  if (res.ok) {
    return { ok: true, status: res.status, data: json as T };
  }
  const problem = json && typeof json === 'object' && 'code' in json ? (json as Problem) : undefined;
  return { ok: false, status: res.status, problem };
}

function isAuthProblem(json: unknown): json is Problem {
  if (!json || typeof json !== 'object' || !('code' in json)) {
    return true;
  }
  const code = (json as Problem).code;
  return (
    code === 'AUTH_INVALID_TOKEN' ||
    code === 'AUTH_TOKEN_EXPIRED' ||
    code === 'AUTH_TOKEN_REVOKED' ||
    code === 'AUTH_INVALID_CREDENTIALS'
  );
}

export const api = {
  async get<T>(path: string): Promise<ApiResult<T>> {
    return perform<T>('GET', path);
  },
  async post<T>(path: string, body?: unknown): Promise<ApiResult<T>> {
    return perform<T>('POST', path, body);
  },
  async patch<T>(path: string, body?: unknown): Promise<ApiResult<T>> {
    return perform<T>('PATCH', path, body);
  },
};

export async function fetchMe(): Promise<ApiResult<User>> {
  const res = await api.get<{ user: User }>('/me');
  if (res.ok && res.data) {
    return { ok: true, status: res.status, data: res.data.user };
  }
  return { ok: false, status: res.status, problem: res.problem };
}
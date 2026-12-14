// Session Bearer token is kept strictly in JS memory (never localStorage/sessionStorage).
let authToken: string | null = null;

export function setAuthToken(token: string | null): void {
  authToken = token;
}

export function getAuthToken(): string | null {
  return authToken;
}

export interface AuthUser {
  id: string;
  email: string;
  displayName: string;
  role: 'admin' | 'analyst' | 'viewer';
}

export async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (authToken) {
    headers.set('Authorization', `Bearer ${authToken}`);
  }
  const response = await fetch(`/api/v1${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401 && path !== '/auth/login' && path !== '/auth/setup') {
    authToken = null;
  }

  const contentType = response.headers.get('content-type') || '';
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    if (contentType.includes('application/json')) {
      const errBody = (await response.json().catch(() => null)) as { error?: string } | null;
      if (errBody?.error) message = errBody.error;
    }
    throw new Error(message);
  }

  if (contentType.includes('application/json')) {
    return (await response.json()) as T;
  }
  return (await response.text()) as unknown as T;
}

export async function downloadReport(format: 'json' | 'csv' | 'html', scope: string, title: string): Promise<void> {
  const headers = new Headers();
  if (authToken) headers.set('Authorization', `Bearer ${authToken}`);
  const params = new URLSearchParams({ format, scope, title });
  const res = await fetch(`/api/v1/reports/export?${params.toString()}`, { headers });
  if (!res.ok) throw new Error('Failed to export report');
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `phantom-${scope}-report.${format === 'html' ? 'html' : format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

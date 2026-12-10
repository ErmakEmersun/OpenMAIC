import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/lib/server/identity/host/education-yarh-jwt', () => ({
  EDUCATION_YARH_COOKIE: '__Host-education_yarh_session',
  educationYarhAuthFromEnvironment: () => ({
    verify: async () => ({ ownerId: 'education-yarh:test', returnPath: '/classroom' }),
  }),
  isEducationYarhAuthEnabled: () => true,
  isInvalidEducationYarhAssertion: () => false,
}));

import { POST } from '@/app/auth/education-yarh/route';

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Education Yarh launch callback', () => {
  it('exchanges the one-time grant server-side and sets only an HttpOnly session cookie', async () => {
    vi.stubEnv('EDUCATION_YARH_API_BASE_URL', 'https://education.example.invalid');
    vi.stubEnv('EDUCATION_YARH_SERVICE_API_KEY', 'server-only-key');
    vi.stubEnv('EDUCATION_YARH_SERVICE_API_SECRET', 'server-only-secret');

    const fetchMock = vi.fn().mockResolvedValue(
      Response.json({ message: { assertion: 'signed.jwt.assertion' } }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const response = await POST(
      new Request('https://openmaic.example/auth/education-yarh', {
        method: 'POST',
        headers: {
          origin: 'https://openmaic.example',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ grant_code: 'A'.repeat(43) }),
      }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, return_path: '/classroom' });
    const cookie = response.headers.get('set-cookie') ?? '';
    expect(cookie).toContain('__Host-education_yarh_session=signed.jwt.assertion');
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('Secure');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toContain('Max-Age=300');
    expect(cookie).toContain('Path=/');

    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, options] = fetchMock.mock.calls[0] as [RequestInfo | URL, RequestInit];
    expect(String(url)).toBe(
      'https://education.example.invalid/api/method/education.api.openmaic.exchange_launch_grant',
    );
    expect(new Headers(options.headers).get('authorization')).toBe(
      'token server-only-key:server-only-secret',
    );
    expect(options.body).toBe(JSON.stringify({ grant_code: 'A'.repeat(43) }));
  });

  it('refuses cross-origin requests before contacting Education Yarh', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const response = await POST(
      new Request('https://openmaic.example/auth/education-yarh', {
        method: 'POST',
        headers: {
          origin: 'https://attacker.example',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ grant_code: 'A'.repeat(43) }),
      }),
    );

    expect(response.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects malformed grants before making an upstream request', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const response = await POST(
      new Request('https://openmaic.example/auth/education-yarh', {
        method: 'POST',
        headers: {
          origin: 'https://openmaic.example',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ grant_code: 'not-a-grant' }),
      }),
    );

    expect(response.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

import {
  EDUCATION_YARH_COOKIE,
  educationYarhAuthFromEnvironment,
  isEducationYarhAuthEnabled,
  isInvalidEducationYarhAssertion,
  type EducationYarhIdentity,
} from '@/lib/server/identity/host/education-yarh-jwt';

const GRANT_CODE = /^[A-Za-z0-9_-]{40,128}$/;
const EXCHANGE_PATH = '/api/method/education.api.openmaic.exchange_launch_grant';

function json(body: Record<string, unknown>, status: number): Response {
  return Response.json(body, {
    status,
    headers: {
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

/**
 * Browser posts the one-time grant in the body. The service credential and
 * signed assertion stay server-side; only an HttpOnly session cookie is set.
 */
export async function POST(request: Request): Promise<Response> {
  const requestUrl = new URL(request.url);
  if (request.headers.get('origin') !== requestUrl.origin) {
    return json({ error: 'Invalid request origin.' }, 403);
  }
  const fetchSite = request.headers.get('sec-fetch-site');
  if (fetchSite && fetchSite !== 'same-origin') {
    return json({ error: 'Cross-origin requests are not accepted.' }, 403);
  }
  if (!request.headers.get('content-type')?.toLowerCase().includes('application/json')) {
    return json({ error: 'A JSON request body is required.' }, 415);
  }
  const contentLength = Number(request.headers.get('content-length') ?? '0');
  if (Number.isFinite(contentLength) && contentLength > 8_192) {
    return json({ error: 'Request body is too large.' }, 413);
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid request body.' }, 400);
  }
  const grantCode =
    body && typeof body === 'object' && 'grant_code' in body
      ? (body as { grant_code?: unknown }).grant_code
      : undefined;
  if (typeof grantCode !== 'string' || !GRANT_CODE.test(grantCode)) {
    return json({ error: 'The launch code is invalid or expired.' }, 400);
  }

  try {
    if (!isEducationYarhAuthEnabled()) {
      return json({ error: 'Education Yarh sign-in is not enabled.' }, 404);
    }

    const baseUrl = process.env.EDUCATION_YARH_API_BASE_URL?.trim();
    const apiKey = process.env.EDUCATION_YARH_SERVICE_API_KEY;
    const apiSecret = process.env.EDUCATION_YARH_SERVICE_API_SECRET;
    if (!baseUrl || !apiKey || !apiSecret) {
      throw new Error('Education Yarh service credentials are not configured.');
    }

    const apiUrl = new URL(baseUrl);
    if (
      apiUrl.protocol !== 'https:' ||
      apiUrl.username ||
      apiUrl.password ||
      apiUrl.pathname !== '/' ||
      apiUrl.search ||
      apiUrl.hash
    ) {
      throw new Error('Education Yarh API base URL must use HTTPS.');
    }

    const upstream = await fetch(new URL(EXCHANGE_PATH, apiUrl), {
      method: 'POST',
      headers: {
        Authorization: `token ${apiKey}:${apiSecret}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ grant_code: grantCode }),
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(5_000),
    });

    if (!upstream.ok) {
      if (upstream.status === 429) {
        return json({ error: 'Too many sign-in attempts. Try again shortly.' }, 429);
      }
      if (upstream.status >= 500) {
        return json({ error: 'Education Yarh is temporarily unavailable.' }, 503);
      }
      return json({ error: 'The launch code is invalid or expired.' }, 401);
    }

    const upstreamBody: unknown = await upstream.json();
    const assertion =
      upstreamBody &&
      typeof upstreamBody === 'object' &&
      'message' in upstreamBody &&
      upstreamBody.message &&
      typeof upstreamBody.message === 'object' &&
      'assertion' in upstreamBody.message
        ? (upstreamBody.message as { assertion?: unknown }).assertion
        : undefined;

    if (typeof assertion !== 'string' || assertion.length > 4_096) {
      return json({ error: 'Education Yarh returned an invalid sign-in response.' }, 502);
    }

    const auth = educationYarhAuthFromEnvironment();
    let identity: EducationYarhIdentity;
    try {
      identity = await auth.verify(assertion);
    } catch (error) {
      if (isInvalidEducationYarhAssertion(error)) {
        return json({ error: 'Education Yarh returned an invalid sign-in assertion.' }, 502);
      }
      return json({ error: 'Education Yarh verification is temporarily unavailable.' }, 503);
    }

    const cookie = [
      `${EDUCATION_YARH_COOKIE}=${assertion}`,
      'Path=/',
      'HttpOnly',
      'Secure',
      'SameSite=Lax',
      'Max-Age=300',
    ].join('; ');

    return Response.json(
      { ok: true, return_path: identity.returnPath },
      {
        headers: {
          'Set-Cookie': cookie,
          'Cache-Control': 'no-store',
          Pragma: 'no-cache',
          'Referrer-Policy': 'no-referrer',
          'X-Content-Type-Options': 'nosniff',
        },
      },
    );
  } catch {
    // Do not log or return credentials, grant codes, assertions or upstream bodies.
    return json({ error: 'Education Yarh sign-in is temporarily unavailable.' }, 503);
  }
}

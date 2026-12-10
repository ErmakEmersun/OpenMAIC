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

function allowedEducationOrigin(): string {
  const configured = process.env.EDUCATION_YARH_ALLOWED_ORIGIN?.trim();
  if (!configured) throw new Error('EDUCATION_YARH_ALLOWED_ORIGIN is not configured.');
  const url = new URL(configured);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('EDUCATION_YARH_ALLOWED_ORIGIN must be a clean HTTPS origin.');
  }
  return url.origin;
}

/**
 * The Education Yarh portal submits a one-time grant as a top-level form POST.
 * This avoids putting the grant in a URL or relying on third-party CORS cookies.
 * The exact portal origin is allowlisted; the assertion and service credentials
 * remain server-side and only an HttpOnly session cookie reaches the browser.
 */
export async function POST(request: Request): Promise<Response> {
  const requestUrl = new URL(request.url);
  let allowedOrigin: string;
  try {
    allowedOrigin = allowedEducationOrigin();
  } catch {
    return json({ error: 'Education Yarh sign-in is not configured.' }, 503);
  }

  if (request.headers.get('origin') !== allowedOrigin) {
    return json({ error: 'The sign-in origin is not allowed.' }, 403);
  }

  const fetchSite = request.headers.get('sec-fetch-site');
  if (fetchSite && !['cross-site', 'same-site', 'same-origin'].includes(fetchSite)) {
    return json({ error: 'This sign-in navigation is not accepted.' }, 403);
  }
  const fetchMode = request.headers.get('sec-fetch-mode');
  const fetchDest = request.headers.get('sec-fetch-dest');
  if ((fetchMode && fetchMode !== 'navigate') || (fetchDest && fetchDest !== 'document')) {
    return json({ error: 'A top-level sign-in navigation is required.' }, 403);
  }

  const contentType = request.headers.get('content-type')?.toLowerCase() ?? '';
  if (!contentType.includes('application/x-www-form-urlencoded')) {
    return json({ error: 'A form POST is required.' }, 415);
  }
  const contentLength = Number(request.headers.get('content-length') ?? '0');
  if (Number.isFinite(contentLength) && contentLength > 8_192) {
    return json({ error: 'Request body is too large.' }, 413);
  }

  let grantCode: FormDataEntryValue | null;
  try {
    const form = await request.formData();
    grantCode = form.get('grant_code');
  } catch {
    return json({ error: 'Invalid sign-in form.' }, 400);
  }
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

    return new Response(null, {
      status: 303,
      headers: {
        Location: new URL(identity.returnPath, requestUrl.origin).toString(),
        'Set-Cookie': cookie,
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  } catch {
    // Do not log or return credentials, grant codes, assertions or upstream bodies.
    return json({ error: 'Education Yarh sign-in is temporarily unavailable.' }, 503);
  }
}

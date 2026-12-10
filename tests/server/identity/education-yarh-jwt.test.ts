import { createServer, type Server } from 'node:http';

import {
  exportJWK,
  generateKeyPair,
  SignJWT,
  type KeyLike,
} from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  createEducationYarhAuth,
  isInvalidEducationYarhAssertion,
} from '@/lib/server/identity/host/education-yarh-jwt';

const ISSUER = 'https://education.example.invalid';
const AUDIENCE = 'openmaic';
const USER = `edu-user:${'a'.repeat(64)}`;
const COURSE_A = `edu-course:${'b'.repeat(64)}`;
const COURSE_B = `edu-course:${'c'.repeat(64)}`;

let server: Server;
let signingKey: KeyLike;
let secondSigningKey: KeyLike;
let auth: ReturnType<typeof createEducationYarhAuth>;

async function signedAssertion(
  claims: Record<string, unknown> = {},
  options: {
    issuer?: string;
    audience?: string;
    subject?: string;
    key?: KeyLike;
    issuedAt?: number;
    notBefore?: number;
    expiration?: number;
  } = {},
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({
    role: 'learner',
    course_id: COURSE_A,
    return_path: '/classroom',
    ...claims,
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'education-yarh-test-key', typ: 'JWT' })
    .setIssuer(options.issuer ?? ISSUER)
    .setAudience(options.audience ?? AUDIENCE)
    .setSubject(options.subject ?? USER)
    .setIssuedAt(options.issuedAt ?? now)
    .setNotBefore(options.notBefore ?? now)
    .setExpirationTime(options.expiration ?? now + 300)
    .setJti('test-jti-value-long-enough')
    .sign(options.key ?? signingKey);
}

function requestWithCookie(assertion: string): { headers: Headers } {
  return {
    headers: new Headers({
      cookie: `__Host-education_yarh_session=${assertion}`,
    }),
  };
}

beforeAll(async () => {
  const pair = await generateKeyPair('RS256', { modulusLength: 2048 });
  signingKey = pair.privateKey;
  const secondPair = await generateKeyPair('RS256', { modulusLength: 2048 });
  secondSigningKey = secondPair.privateKey;

  const publicJwk = await exportJWK(pair.publicKey);
  Object.assign(publicJwk, {
    kid: 'education-yarh-test-key',
    alg: 'RS256',
    use: 'sig',
  });

  server = createServer((_request, response) => {
    response.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'public, max-age=300',
    });
    response.end(JSON.stringify({ keys: [publicJwk] }));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('JWKS test server did not bind.');

  auth = createEducationYarhAuth({
    issuer: ISSUER,
    audience: AUDIENCE,
    jwksUrl: new URL(`http://127.0.0.1:${address.port}/jwks`),
  });
});

afterAll(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('Education Yarh owner authentication', () => {
  it('does not apply when the session cookie is absent', async () => {
    await expect(auth.method.authenticate({ headers: new Headers() })).resolves.toEqual({
      status: 'not-applicable',
    });
  });

  it('rejects an empty or ambiguous session cookie', async () => {
    await expect(
      auth.method.authenticate({
        headers: new Headers({
          cookie:
            '__Host-education_yarh_session=first; __Host-education_yarh_session=second',
        }),
      }),
    ).resolves.toMatchObject({ status: 'invalid' });
  });

  it('verifies the signature and maps the learner to a course-scoped owner', async () => {
    const assertion = await signedAssertion();
    const result = await auth.method.authenticate(requestWithCookie(assertion));

    expect(result.status).toBe('authenticated');
    if (result.status !== 'authenticated') throw new Error('Expected authenticated principal.');

    expect(result.principal).toMatchObject({
      ownerId: `education-yarh:${USER}:${COURSE_A}`,
      kind: 'user',
      assurance: 'verified',
      channel: 'education-yarh-jwt',
    });
    expect(result.principal.roles.size).toBe(0);
    expect(auth.method.describeStoredOwner(result.principal.ownerId)).toEqual({ kind: 'user' });
  });

  it('keeps different learners and courses in separate owner partitions', async () => {
    const first = await auth.verify(await signedAssertion({}, { subject: USER }));
    const second = await auth.verify(
      await signedAssertion({ course_id: COURSE_B }, { subject: USER }),
    );
    const third = await auth.verify(
      await signedAssertion({}, { subject: `edu-user:${'d'.repeat(64)}` }),
    );

    expect(first.ownerId).not.toBe(second.ownerId);
    expect(first.ownerId).not.toBe(third.ownerId);
  });

  it.each([
    ['wrong issuer', {}, { issuer: 'https://attacker.example.invalid' }],
    ['wrong audience', {}, { audience: 'another-service' }],
    ['expired assertion', {}, {
      issuedAt: Math.floor(Date.now() / 1000) - 600,
      notBefore: Math.floor(Date.now() / 1000) - 600,
      expiration: Math.floor(Date.now() / 1000) - 300,
    }],
    ['future not-before', {}, {
      notBefore: Math.floor(Date.now() / 1000) + 600,
    }],
    ['invalid signature', {}, { key: undefined }],
  ])('rejects %s', async (label, claims, options) => {
    let assertion: string;
    if (label === 'invalid signature') {
      assertion = await signedAssertion(claims, { ...options, key: secondSigningKey });
    } else {
      assertion = await signedAssertion(claims, options);
    }
    const result = await auth.method.authenticate(requestWithCookie(assertion));
    expect(result.status).toBe('invalid');
  });

  it.each([
    ['non-learner role', { role: 'admin' }],
    ['non-opaque subject', {}, { subject: 'learner@example.invalid' }],
    ['non-opaque course', { course_id: 'COURSE-001' }],
    ['unapproved return path', { return_path: 'https://attacker.invalid' }],
  ])('rejects %s claims', async (_label, claims, options) => {
    const assertion = await signedAssertion(claims, options);
    const result = await auth.method.authenticate(requestWithCookie(assertion));
    expect(result.status).toBe('invalid');
  });

  it('distinguishes invalid assertions from a JWKS infrastructure failure', async () => {
    const assertion = await signedAssertion({}, { key: secondSigningKey });
    let caught: unknown;
    try {
      await auth.verify(assertion);
    } catch (error) {
      caught = error;
    }
    expect(isInvalidEducationYarhAssertion(caught)).toBe(true);
  });
});

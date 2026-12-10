import { createServer, type Server } from 'node:http';

import {
  exportJWK,
  generateKeyPair,
  SignJWT,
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
type TestPrivateKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];

let signingKey: TestPrivateKey;
let secondSigningKey: TestPrivateKey;
let auth: ReturnType<typeof createEducationYarhAuth>;

type SignedAssertionOptions = {
  issuer?: string;
  audience?: string;
  subject?: string;
  key?: TestPrivateKey;
  issuedAt?: number;
  notBefore?: number;
  expiration?: number;
};

async function signedAssertion(
  claims: Record<string, unknown> = {},
  options: SignedAssertionOptions = {},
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
    expect(auth.method.describeStoredOwner?.(result.principal.ownerId)).toEqual({ kind: 'user' });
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

  const rejectedTokens: Array<{
    label: string;
    claims?: Record<string, unknown>;
    options?: SignedAssertionOptions;
  }> = [
    { label: 'wrong issuer', options: { issuer: 'https://attacker.example.invalid' } },
    { label: 'wrong audience', options: { audience: 'another-service' } },
    {
      label: 'expired assertion',
      options: {
        issuedAt: Math.floor(Date.now() / 1000) - 600,
        notBefore: Math.floor(Date.now() / 1000) - 600,
        expiration: Math.floor(Date.now() / 1000) - 300,
      },
    },
    { label: 'future not-before', options: { notBefore: Math.floor(Date.now() / 1000) + 600 } },
  ];

  it.each(rejectedTokens)('rejects $label', async ({ claims = {}, options = {} }) => {
    const assertion = await signedAssertion(claims, options);
    const result = await auth.method.authenticate(requestWithCookie(assertion));
    expect(result.status).toBe('invalid');
  });

  it('rejects a JWT with an invalid signature', async () => {
    const assertion = await signedAssertion({}, { key: secondSigningKey });
    const result = await auth.method.authenticate(requestWithCookie(assertion));
    expect(result.status).toBe('invalid');
  });

  const invalidClaims: Array<{
    label: string;
    claims?: Record<string, unknown>;
    options?: SignedAssertionOptions;
  }> = [
    { label: 'non-learner role', claims: { role: 'admin' } },
    { label: 'non-opaque subject', options: { subject: 'learner@example.invalid' } },
    { label: 'non-opaque course', claims: { course_id: 'COURSE-001' } },
    { label: 'unapproved return path', claims: { return_path: 'https://attacker.invalid' } },
  ];

  it.each(invalidClaims)('rejects $label claims', async ({ claims = {}, options = {} }) => {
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

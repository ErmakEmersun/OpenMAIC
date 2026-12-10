import { createRemoteJWKSet, errors, jwtVerify } from 'jose';

import type { OwnerAuthMethod } from '@/lib/server/identity';

export const EDUCATION_YARH_COOKIE = '__Host-education_yarh_session';

const OWNER_ID =
  /^education-yarh:edu-user:[a-f0-9]{64}:edu-course:[a-f0-9]{64}$/;
const USER_SUBJECT = /^edu-user:[a-f0-9]{64}$/;
const COURSE_SUBJECT = /^edu-course:[a-f0-9]{64}$/;

const TOKEN_ERRORS = [
  errors.JWTExpired,
  errors.JWTClaimValidationFailed,
  errors.JWTInvalid,
  errors.JWSInvalid,
  errors.JWSSignatureVerificationFailed,
  errors.JWKSNoMatchingKey,
  errors.JWKSMultipleMatchingKeys,
  errors.JOSEAlgNotAllowed,
  errors.JOSENotSupported,
];

export interface EducationYarhAuthConfig {
  issuer: string;
  audience: string;
  jwksUrl: URL;
}

export interface EducationYarhIdentity {
  ownerId: string;
  returnPath: '/classroom';
}

/** A malformed or cryptographically invalid assertion, not an IdP outage. */
export class InvalidEducationYarhAssertion extends Error {
  constructor() {
    super('Invalid Education Yarh assertion');
    this.name = 'InvalidEducationYarhAssertion';
  }
}

export function isInvalidEducationYarhAssertion(error: unknown): boolean {
  return (
    error instanceof InvalidEducationYarhAssertion ||
    TOKEN_ERRORS.some((ErrorType) => error instanceof ErrorType)
  );
}

function readCookie(headers: Headers): { present: boolean; value?: string } {
  const cookieHeader = headers.get('cookie');
  if (!cookieHeader) return { present: false };

  const matches = cookieHeader
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part.slice(0, part.indexOf('=')) === EDUCATION_YARH_COOKIE);

  if (matches.length === 0) return { present: false };
  if (matches.length !== 1) return { present: true };

  const separator = matches[0].indexOf('=');
  const value = matches[0].slice(separator + 1);
  return { present: true, value: value || undefined };
}

/**
 * Build the host identity method and its verifier. The URL is deliberately
 * injected so tests can use a loopback JWKS server; production configuration
 * below requires HTTPS.
 */
export function createEducationYarhAuth(config: EducationYarhAuthConfig): {
  method: OwnerAuthMethod;
  verify: (assertion: string) => Promise<EducationYarhIdentity>;
} {
  const jwks = createRemoteJWKSet(config.jwksUrl, {
    timeoutDuration: 5_000,
    cooldownDuration: 30_000,
    cacheMaxAge: 5 * 60_000,
  });

  const verify = async (assertion: string): Promise<EducationYarhIdentity> => {
    if (!assertion || assertion.length > 4_096) throw new InvalidEducationYarhAssertion();

    const { payload, protectedHeader } = await jwtVerify(assertion, jwks, {
      issuer: config.issuer,
      audience: config.audience,
      algorithms: ['RS256'],
      requiredClaims: [
        'iss',
        'aud',
        'sub',
        'iat',
        'nbf',
        'exp',
        'jti',
        'role',
        'course_id',
        'return_path',
      ],
      maxTokenAge: '5m',
      clockTolerance: 30,
    });

    if (
      protectedHeader.alg !== 'RS256' ||
      protectedHeader.typ !== 'JWT' ||
      typeof protectedHeader.kid !== 'string' ||
      protectedHeader.kid.length === 0 ||
      typeof payload.sub !== 'string' ||
      !USER_SUBJECT.test(payload.sub) ||
      typeof payload.course_id !== 'string' ||
      !COURSE_SUBJECT.test(payload.course_id) ||
      payload.role !== 'learner' ||
      payload.return_path !== '/classroom' ||
      typeof payload.jti !== 'string' ||
      payload.jti.length < 16
    ) {
      throw new InvalidEducationYarhAssertion();
    }

    return {
      ownerId: `education-yarh:${payload.sub}:${payload.course_id}`,
      returnPath: '/classroom',
    };
  };

  const method: OwnerAuthMethod = {
    name: 'educationYarhJwt',
    async authenticate(req) {
      const credential = readCookie(req.headers);
      if (!credential.present) return { status: 'not-applicable' };
      if (!credential.value) {
        return { status: 'invalid', reason: 'empty or ambiguous Education Yarh cookie' };
      }

      try {
        const identity = await verify(credential.value);
        return {
          status: 'authenticated',
          principal: {
            ownerId: identity.ownerId,
            kind: 'user',
            roles: new Set(),
            assurance: 'verified',
            channel: 'education-yarh-jwt',
          },
        };
      } catch (error) {
        if (isInvalidEducationYarhAssertion(error)) {
          return { status: 'invalid', reason: 'invalid Education Yarh assertion' };
        }
        // A JWKS endpoint outage is a server fault, never an anonymous fallback.
        throw error;
      }
    },
    describeStoredOwner(ownerId) {
      return OWNER_ID.test(ownerId) ? { kind: 'user' } : undefined;
    },
  };

  return { method, verify };
}

let environmentAuth:
  | ReturnType<typeof createEducationYarhAuth>
  | undefined;

/** The feature is opt-in; an unrecognised value is a boot error, not a silent fallback. */
export function isEducationYarhAuthEnabled(): boolean {
  const value = process.env.EDUCATION_YARH_AUTH_ENABLED?.trim().toLowerCase();
  if (!value || value === 'false') return false;
  if (value !== 'true') {
    throw new Error('EDUCATION_YARH_AUTH_ENABLED must be either true or false.');
  }
  return true;
}

/** Read the exact HTTPS origin permitted to submit launch forms. */
export function educationYarhAllowedOriginFromEnvironment(): string {
  const configured = process.env.EDUCATION_YARH_ALLOWED_ORIGIN?.trim();
  if (!configured) throw new Error('EDUCATION_YARH_ALLOWED_ORIGIN is required.');
  const url = new URL(configured);
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  ) {
    throw new Error('EDUCATION_YARH_ALLOWED_ORIGIN must be a clean HTTPS origin.');
  }
  return url.origin;
}

export interface EducationYarhServiceConfig {
  apiUrl: URL;
  apiKey: string;
  apiSecret: string;
}

/** Read the server-only Frappe service endpoint and credentials. */
export function educationYarhServiceConfigFromEnvironment(): EducationYarhServiceConfig {
  const baseUrl = process.env.EDUCATION_YARH_API_BASE_URL?.trim();
  const apiKey = process.env.EDUCATION_YARH_SERVICE_API_KEY?.trim();
  const apiSecret = process.env.EDUCATION_YARH_SERVICE_API_SECRET?.trim();
  if (!baseUrl || !apiKey || !apiSecret) {
    throw new Error('Education Yarh API base URL and service credentials are required.');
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
    throw new Error('Education Yarh API base URL must be a clean HTTPS origin.');
  }
  return { apiUrl, apiKey, apiSecret };
}

/** Read and validate the deployment's fixed issuer, audience and HTTPS JWKS URL. */
export function educationYarhAuthFromEnvironment(): ReturnType<
  typeof createEducationYarhAuth
> {
  if (environmentAuth) return environmentAuth;
  educationYarhAllowedOriginFromEnvironment();
  educationYarhServiceConfigFromEnvironment();

  const issuer = process.env.EDUCATION_YARH_ISSUER?.trim();
  const audience = process.env.EDUCATION_YARH_AUDIENCE?.trim();
  const jwksValue = process.env.EDUCATION_YARH_JWKS_URL?.trim();
  if (!issuer || !audience || !jwksValue) {
    throw new Error(
      'Education Yarh authentication requires EDUCATION_YARH_ISSUER, EDUCATION_YARH_AUDIENCE and EDUCATION_YARH_JWKS_URL.',
    );
  }

  const issuerUrl = new URL(issuer);
  const jwksUrl = new URL(jwksValue);
  if (
    issuerUrl.protocol !== 'https:' ||
    issuerUrl.username ||
    issuerUrl.password ||
    issuerUrl.search ||
    issuerUrl.hash ||
    jwksUrl.protocol !== 'https:' ||
    jwksUrl.username ||
    jwksUrl.password ||
    jwksUrl.search ||
    jwksUrl.hash
  ) {
    throw new Error('Education Yarh issuer and JWKS endpoint must use HTTPS.');
  }

  environmentAuth = createEducationYarhAuth({ issuer, audience, jwksUrl });
  return environmentAuth;
}

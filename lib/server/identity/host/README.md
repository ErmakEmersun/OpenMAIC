# Host auth methods

This directory is where a deployment keeps its own owner auth methods (see
"Owner identity" in the repository README): a session cookie, an API key, or
a gateway-signed token such as the README's JWT recipe. OpenMAIC ships nothing
here.

It is the only place outside core that may read identity headers: the
boundary test (`tests/server/identity/cookie-guard.test.ts`) fails on gateway
identity headers (`cf-access-*`, `x-goog-iap-jwt-assertion`,
`x-forwarded-user`, ...) and on reads of an incoming `Authorization` header
anywhere else, including the rest of `lib/server/identity/`. Code here uses
the public surface (`@/lib/server/identity`), not the resolution internals.

Register the methods from `instrumentation.ts` with
`configureOwnerAuthentication({ methods: [...] })`.

The middleware mints the anonymous owner cookie on page navigations
(`anonymousOwnerForNavigation` in `middleware.ts`, see `../navigation.ts`); it
cannot see these registrations. Set `OWNER_ANONYMOUS_PREMINT=false` only when
your registration sets `anonymousFallback: false` (the server warns at startup
when it does and pre-minting is on). With the anonymous fallback on, keep it,
and skip it there only for the requests your methods authenticate.


## Education Yarh launch bridge

The optional Education Yarh adapter is a host integration, not a built-in
OpenMAIC identity provider. It is disabled unless
`EDUCATION_YARH_AUTH_ENABLED=true` is explicitly set.

The supported browser flow is:

1. The learner starts in Education Yarh and receives a one-time grant (never a
   JWT) from the Frappe launch endpoint.
2. The browser submits that grant in the body of a top-level HTML form POST to
   `/auth/education-yarh`. The exact HTTPS Education Yarh origin is allowlisted;
   the grant is never placed in a URL, fragment, or log. A top-level form
   navigation avoids cross-site CORS cookie restrictions.
3. This route exchanges the grant with Frappe using the server-only API key and
   secret. It verifies the returned RS256 assertion against the configured
   HTTPS JWKS endpoint and sets a five-minute `__Host-` HttpOnly, Secure,
   SameSite=Lax cookie. Neither the service credential nor assertion is
   returned to browser JavaScript.
4. The owner method verifies that cookie on every owner-scoped request.
   Missing credentials are `not-applicable`; present but invalid credentials
   are `invalid`, and the registration disables anonymous fallback.
5. The owner id is scoped to both the pseudonymous learner and pseudonymous
   course. Learners receive no OpenMAIC publish or admin roles.

Configure the following server-side variables before enabling the feature:

- `EDUCATION_YARH_ALLOWED_ORIGIN`: exact HTTPS origin of the Education Yarh portal that may submit launch forms.
- `EDUCATION_YARH_API_BASE_URL`: HTTPS origin of the Frappe Education Yarh site.
- `EDUCATION_YARH_SERVICE_API_KEY` and
  `EDUCATION_YARH_SERVICE_API_SECRET`: a dedicated Frappe API identity with
  no application roles (only Frappe's implicit `All` role).
- `EDUCATION_YARH_ISSUER` and `EDUCATION_YARH_AUDIENCE`: exact JWT claims.
- `EDUCATION_YARH_JWKS_URL`: HTTPS URL of the Frappe public JWKS endpoint.
- `OWNER_SINGLE_USER=false`: override the Docker Compose personal-installation default.
- `OWNER_ANONYMOUS_PREMINT=false`: do not mint anonymous owner cookies for
  this deployment.
- Leave `PERSISTENCE_SHARED_OWNER_ID` unset unless a shared-team method is
  deliberately registered as the final owner-auth method.

The adapter accepts only RS256, requires issuer, audience, subject, issued-at,
not-before, expiry, jti, role, course_id and return_path claims, and accepts
only the learner role and the fixed `/classroom` return path. It rejects
malformed, expired, wrong-issuer, wrong-audience, wrong-signature and
wrong-scope assertions. A JWKS network outage is a server error, not an
anonymous sign-in.

This integration is opt-in and does not connect to a live Education Yarh
instance by default. Use synthetic learners and courses until the complete
gateway, callback, owner-isolation and revocation tests pass.

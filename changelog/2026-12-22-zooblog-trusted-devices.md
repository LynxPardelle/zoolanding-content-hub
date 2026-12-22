# ZooBlog device delegation

Added a revocable per-device editorial grant constrained to the shared blog's ZooBeriah primary site. Enrollment requires the private recent-MFA attestation produced by Auth Admin. The application uses separate HttpOnly grant and short-session cookies and enforces CSRF, exact origin, live approval and permissions. Each rotation invalidates previous material. Delegated writes use conditional metadata transactions.

Offline checks cover enrollment evidence, replay, per-device revocation, expiry, CSRF, scope, publication and unchanged ordinary editor behavior. The code-only release route preserves a recovery artifact. Deployment and device enrollment require independent runtime verification.

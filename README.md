# BlockTransfer Support Portal

A steward workspace for handling investor support cases. IssuerLink is a separate product. This repository follows the [GNU Affero General Public License v3.0 or later](LICENSE).

## Run the first slice locally

Requires Node.js 22 or later.

```sh
npm ci
npm test
npm start
```

Open `http://127.0.0.1:4173`. Start verification, open the approval link, and enter the six-digit comparison code shown in the portal. The signed demo proof can be redeemed once, by the browser that started the request. Refresh to see the short-lived demo session; clear it to start again.

The QR contains an approval URL and an opaque request identifier, not the comparison code, account details, or a transaction. The QR uses a loopback URL: use the approval link on the same computer for this slice. The companion is **simulated** and signs with an ephemeral test key. This demonstrates the handoff, not identity verification. The server refuses production mode, binds to loopback only, and connects to no accounts, identity services, databases, or transaction networks.

The interaction is inspired by the [device approval pattern in RFC 8628](https://www.rfc-editor.org/rfc/rfc8628); it is not an OAuth implementation or a WalletConnect integration.

## One PR at a time

| Area | Next behavior and connection boundary |
| --- | --- |
| **Auth** | Define an Investor App deep link, enrolled device-key validation, server-bound challenge and audience checks, staff sign-in with MFA, role/issuer scope, and case assignment. A last-four match can assist lookup, never authenticate anyone. |
| **Holdings** | Read-only case-scoped holdings and provenance, with server-side authorization on each retrieval. No trading or transfers. |
| **Activity** | Case timeline and append-only audit events for access, access denials, evidence review, and disposition. Do not put documents, identifiers, or secrets in audit payloads. |
| **PII** | Need-to-know masked views; narrowly scoped document review, retention and access auditing. Use synthetic files until storage, retention, and permission policies are approved. |
| **Proxy** | Read-only eligibility and status, then reviewable support requests. No vote casting, changes to voting instructions, or impersonation. |
| **Security** | Review queue for suspected fraud, possible sanctions matches, and proposed restrictions or releases. Record the evidence reference, reviewer, reason, decision and time. Separate proposing from independently approving a decision. No automatic match disposition or freeze, no live sanctions lookup, and no production account mutation in this repository until the connection, controls, and policy are approved. |

Before connecting real systems, obtain the authoritative policy owner and integration contracts for staff identity, Investor App credential enrollment and recovery, case permissions, document storage and retention, audit export, sanctions review, and any account restriction operation. Prove permissions and isolation with synthetic cases first. The demo credentials and in-memory session store are not reusable in production.

The [case-scoped identity and document boundary](docs/identity-boundary.md) shows how onboarding status and encrypted document delivery can stay separate. The fixtures distinguish a reported onboarding status from permission to retrieve a document. The demo does not expose a live endpoint for personal information.

A test harness can inject synthetic steward sessions and case grants to exercise the server-side access check. The ordinary demo does not enable this route, and investor pairing does not grant staff access. This is not a staff login or a production identity integration.

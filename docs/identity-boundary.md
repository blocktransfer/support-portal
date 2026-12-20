# Case-scoped identity and document boundary

The [Identity Verification repository](https://github.com/blocktransfer/identity-verification) describes onboarding and a future SEP-12 server. It does not currently supply a server implementation. This slice has no production connector, upload form, network call, pinning job, or portal route. It exists only to exercise the proposed separation with synthetic bytes.

| Boundary | What this test slice proves | What it does not do |
| --- | --- | --- |
| KYC onboarding | A separately authorized case reader projects only the four recognized SEP-12 customer statuses from a synthetic adapter. It drops upstream identifiers, messages, and fields. | It does not collect onboarding data, contact an anchor, retain a JWT, or change verification status. |
| Case authorization | A trusted authorization adapter must return an unexpired grant for this actor, case, record, recipient key and action. A portal pairing session cannot supply that grant. The reader rechecks after reading and refuses to return a result if it cannot record the allowed access. | There is no actor enrollment, real consent/assignment service, persistent audit, or transactional revocation system. Audit entries contain opaque references and outcomes only. |
| Storage | The storage interface returns a serialized encrypted envelope. Metadata is bound as authenticated data to a fresh AES-256-GCM ciphertext. A separate investor encryption public key wraps the content key with RSA-OAEP/SHA-256. The portal reader only returns the checked envelope. | It does not resolve a CID or public URL, publish a record, export a key, recover a wallet seed, or decrypt anything in the portal. |
| Investor access | The investor-side helper needs the scoped envelope and the non-exportable recipient key. A different key or tampered scope cannot open the document. | The crypto choice is a tested demo, not a production key protocol or a derivation from a Stellar signing key. |

[SEP-12](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0012.md) defines KYC data exchange behind SEP-10 or SEP-45 web authentication. It does not specify this storage envelope or grant Support access to investor documents. If integrated later, the identity service must handle the authenticated exchange and verify the appropriate account/customer mapping. Keep its credentials out of the portal. A Support status read is separate from document delivery; neither implies decryption. Never put raw identity data, wallet seeds, government identifiers, access tokens, or files on-chain, in logs, or in published repository fixtures.

Before connecting a real store, approve key enrollment and possession verification, case permissions, audited access, rotation and recovery, metadata minimization, storage retention/deletion, and rules for legal disclosure. A grant revocation can block future delivery, but cannot delete a previously obtained ciphertext/key combination or guarantee deletion across replicated peers. This demo deliberately uses no shared/public store.

Run the synthetic tests with `npm test`.

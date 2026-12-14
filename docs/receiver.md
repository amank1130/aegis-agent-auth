# Receiver verification for local deliveries

Run `python examples/export_pilot.py` with the checkout installed. The CLI selects
`Pilot(..., verified=True)`. The original transport remains the default for
programmatic Pilot callers and the comparison benchmark. The HTTP demo and
external services do not automatically acquire this check.

The trusted host verifies the reviewer and consumes approval before invoking
the registered handler. Only that handler should have access to DeliveryIssuer.
It issues a fresh HMAC-SHA256 proof for the canonical effective request, audience,
policy digest, issue time and random 256-bit nonce. This attests host admission.
The receiver relies on the host to enforce human review. Anyone with the
shared key can issue proofs, including the receiver. Never expose that key
or a signing endpoint to the agent. Treat proofs as sensitive capabilities.

VerifiedInbox accepts a typed AuthorizationContext and proof. It verifies
the exact bytes it stores, checks freshness under a SQLite write lock and
inserts the nonce and payload together. A duplicate returns False. A storage
error raises and the pilot reports an uncertain outcome. After a lost reply,
inspect the receiver before retrying. Never mint a fresh proof for a retry.
Two separately issued proofs can authorize two deliveries of identical data.

The proof expires after 30 seconds and depends on a trusted clock. Revocation
after issuance is not checked. Pin the expected audience, current policy digest
and a dedicated random key per receiver outside the request. All workers must
use the same protected database. Preserve its nonce records across restarts.
The pilot creates an ephemeral key and uses synthetic data. The inbox stores
full delivery data, separate from redacted audit logs.

The SQLite insert is the entire protected effect. Direct database access,
arbitrary code in the trusted process and alternate unguarded destinations
remain outside this boundary. External sends and payments require their own
receiver enforcement and idempotency handling.

Run `python -m unittest tests.unit.test_receiver` to exercise the receiver.

## Phase 1 — signed operations

The SDK also offers an opt-in asymmetric path in `aegis.signed_delivery`.
The CLI above still demonstrates the shared-key prototype. The signed path
requires a trusted Ed25519 provider. For a complete local example see
`tests/unit/test_signed_delivery.py`, especially `test_approved_end_to_end`.
Run `python -m unittest tests.unit.test_signed_delivery -v` with Node.js 24
available for the test provider. Without Node these tests skip locally.
The SDK does not invoke Node or install a cryptography library.

The trusted host provisions raw 32-byte public keys independently. A signer
accepts bytes and returns a 64-byte Ed25519 signature. A verifier accepts
(public key, message, signature) and must return the boolean True only on
successful Ed25519 verification. Adapt libraries that return None on success
explicitly. Never trust keys, callbacks or routing supplied by the agent.

~~~python
from aegis.approval.binding import policy_digest
from aegis.signed_delivery import PermitIssuer, SignedConnector, SignedInbox, Target

target = Target("ticket-inbox", "pilot", policy_digest(active_policy))
issuer = PermitIssuer(target, host_public, host_sign)
inbox = SignedInbox(path, target, frozenset({host_public}), receiver_public, receiver_sign, verify)
handler = SignedConnector(issuer, inbox.accept, frozenset({receiver_public}), verify)
binding = ToolBinding(contract, handler, require_receipt=True)
~~~

Supply the same active policy to the executor and issuer. The receiver must
independently pin the expected target and policy. Register the handler only
behind guarded execution. Possession of the signing capability authorizes
issuance. A permit attests host authorization, not human presence. Keep
authorization and receipt private keys separate. This Python example models
the roles in one process and provides no isolation from arbitrary host code.

Assign an operation ID in the trusted host before review. Use request_id
consistently for every retry, unique across the receiver and all its tenants.
A new ID is a new operation. Persist the exact effective review request in
protected host storage before sending if restart recovery is needed. The
receiver stores full canonical request bytes as sensitive application data.
Its primary key is (receiver, request_id). Even freshly signed retries with
the same content return the original receipt. Changed content or policy with
that ID conflicts. Keep one durable database across workers and restarts.
Never roll back its history or delete deduplication rows.

The receiver checks the pinned issuer, signature, 30-second validity window
and durable revocation list before inserting. Rotate by provisioning old and
new issuer public keys during overlap, switching issuance, then calling
`inbox.revoke(old_public)` on the shared database. Revocation serializes with
writes and cannot undo a prior commit. Rotate receipt keys using
`previous_receipt_keys` and update host trust sets. Remove compromised receipt
keys from all verifiers. Historical proofs under removed keys then fail
verification. Keep clocks synchronized and signing calls bounded.

Only a verified positive receipt confirms delivery. A timeout, an unsigned
refusal or an invalid receipt leaves the connector outcome uncertain.
Use `inbox.recover(review.request)` from an authenticated host and independently
check `result.receipt.verifies(target, review.request, trusted_keys, verify)`
on a confirmed result. A missing row is a snapshot, not proof an in-flight
write cannot commit. The receipt proves the receiver attested to this
operation. It does not distinguish first delivery from lookup. Release it
only after commit. The trusted signer must not publish provisional signatures.
The signed inbox covers a SQLite insert only. No external payment, remote
transport, key management service or hardware identity is included.

## Recovering after a lost confirmation

Keep the host-assigned operation ID and the exact effective request from review.
After an uncertain outcome, an authenticated host can call
`connector.reconcile(review.request, inbox.probe)`. This performs a lookup
and independently checks the signed receipt against the original request
and pinned receiver keys. It never issues a permit or sends a delivery.
A successful lookup confirms the prior operation even after permit expiry.
Keep the original audit event as evidence that the first response was lost.

For diagnostics, `inbox.probe(request)` returns IN_PROGRESS when an admitted
writer in this Python process is handling the same database, receiver,
operation ID and request digest. A different digest under that active ID
returns CONFLICT without a receipt. BUSY means contention without an
identified matching writer, including other processes and unrelated writes.
These observations are transient. Only a verified stored receipt confirms
completion. A failed attempt clears its live marker on rollback. NOT_FOUND
means no committed row was visible at lookup time and cannot establish why.
No diagnostic state authorizes another send. Retry the lookup with bounded backoff or escalate for review.
A conflicting request returns CONFLICT without disclosing the old receipt.
Missing, conflicting, busy, corrupt or unverifiable evidence leaves
`reconcile` uncertain. Protect lookup access with host authentication.

Run `python -m unittest tests.unit.test_signed_delivery -v` with Node installed.
The combined test drops the reply after commit, synchronizes two identical
retries and one changed recipient, then compares the actual stored bytes to
the reviewed operation. A separate child process exits immediately before
SQLite commits to exercise crash rollback. These checks only cover SQLite
effects. External transfers require independent provider reconciliation.

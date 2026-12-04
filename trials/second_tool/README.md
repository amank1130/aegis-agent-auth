# Adding refunds to an approved document-export host

From the repository root with the SDK installed, run
`python -m trials.second_tool.run --rounds 20`. The command emits individual
samples and exits nonzero on an unexpected decision, connector invocation,
receiver payload, account balance or ledger posting. The starting revision for
both adapters is 8ce713a. Compare the implementation diffs with:

~~~sh
git diff 8ce713a ca273fb -- examples/document_vault.py trials/document_comparison/run.py trials/second_tool/sdk.py trials/second_tool/refund-rule.yaml
git diff 8ce713a ca273fb -- trials/document_comparison/native.py trials/second_tool/native.py
~~~

Both hosts keep document export active and use the same versioned file receiver,
refund connector and SQLite purchase ledger. They use equivalent trusted agent
and reviewer sessions, matching initial balances, and the same request ID for
the reviewed export and the attempted refund. Ten cases per implementation run
in seeded random order each round in fresh directories. The timed interval
covers the pending request, trusted approval and execution. It excludes fixture
setup and receiver inspection. The concurrency case starts two submitters
behind a barrier, sharing one approval. The harness counts connector calls as
well as postings, so the ledger's independent idempotency check cannot conceal
a second invocation. Tests are local and use synthetic money.

## Integration and maintenance

| Change from the export-only baseline | AEGIS | Application-native |
| --- | --- | --- |
| Existing files edited | Vault registration and benchmark wrapper, +11/-4 lines combined | Native guard dispatch, +19/-4 lines |
| New host integration | 33 Python lines and 9 YAML lines | 30 Python lines |
| Existing identity verification, approval consumption transaction and audit persistence | Reused | Reused |
| Rule maintenance exercise | Restrict the YAML resource allowlist to customer-a | Restrict the host's order-to-account allowlist to order-a |
| Regression evidence for either edit | Customer B succeeds under the original rule, then is denied under the restricted rule; customer A still succeeds | Same three cases |

Counts include whitespace and exclude the common workload and business connector.
The SDK guard uses typed arguments and policy selectors. The native host implements
dispatch and validates refund fields in Python. The maintenance exercise selects
the policy variant when constructing each host. Live policy rollout and
invalidation of outstanding approvals are outside this workload. No independent
developer integration time was measured.

Raw evidence: [all samples](../../docs/benchmark-results/second-tool-comparison.json).

## Register a refund tool in a Python host

The trusted application supplies the refund callable once at startup. From the
repository root, this example constructs a local vault with a synthetic connector.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from aegis import ConnectorReceipt, ReceiptCode
from examples.document_vault import Vault
from examples.registered_tools import registered_tools

postings = []


def refund(request):
    postings.append((request.arguments["order"], request.arguments["cents"]))
    return ConnectorReceipt(
        operation_id=request.request_id,
        code=ReceiptCode.CONFIRMED,
        provider_reference=f"local-{len(postings)}",
    )


with TemporaryDirectory() as directory:
    host = Vault(
        Path(directory),
        additional_bindings=registered_tools(refund),
        policy_text=Path("examples/policies/vault-refunds.yaml").read_bytes(),
    )
    # The application submits requests through host.executor.execute().
```

The [registration module](../../examples/registered_tools.py) bounds the refund amount,
derives the customer from the order, and requires a connector receipt. Omitting
`policy_text` selects the vault's original policy. A registered refund then gets
`DENY/NO_MATCH` with zero connector calls. The [refund policy](../../examples/policies/vault-refunds.yaml)
is a complete replacement policy that preserves the vault rules and adds a scoped
approval requirement. Keep shared vault rules aligned when editing either policy.
Only the trusted host should hold the connector and select the policy.

Run `python -m unittest tests.unit.test_registered_tools` for the uncovered tool
case and `python -m trials.second_tool.run --rounds 20` for the comparison with
approvals enabled. The [registration rerun](../../docs/benchmark-results/second-tool-registration.json)
records each invocation count, outcome and timing.

Relative to `ca273fb`, the SDK adapter shrank from 33 to 12 lines (+5/-26).
The new startup module is 28 lines and the standalone policy is 31 lines,
including 22 shared vault policy lines. The existing vault, native adapter,
identity verification, approval transaction and audit code required zero edits.
These counts describe the integration files and exclude tests and documentation.

In the registration rerun, each implementation passed 200/200 cases. Across the
20 normal approved refunds, median/p95 elapsed time was 100.695/116.380 ms for
AEGIS and 82.781/104.674 ms for native. These timings include the local fixture
and storage work. They do not isolate the cost of authorization or registration.

## Recorded results

Across 20 seeded rounds, each implementation passed 200/200 scenarios. No export approval posted a refund. Changed amounts and accounts produced zero postings. Replay and concurrent submissions each produced one connector invocation and one posting. The restricted rule blocked customer B and preserved customer A's refund.

For 20 normal approved refunds, AEGIS median/p95 were 76.413/91.311 ms. Native median/p95 were 60.338/70.206 ms. Both reused their original approval transactions. The measured integration added 53 lines and removed 4 for AEGIS, versus 49 added and 4 removed for native. This fixture did not demonstrate a code-size or speed advantage for AEGIS.

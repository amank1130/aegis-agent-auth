# Confidential document export comparison

This local benchmark compares the AEGIS vault example with an application-specific
Python/SQLite approval implementation. Both receive the same requests, local storage
permissions, synthetic agent/reviewer roles, versioned store and receiver process.
Each workflow starts in a fresh temporary directory. Code running with independent
filesystem privileges is outside this comparison.

The native fixture stores a hash of a random approval reference, the canonical request
digest, expiry and state. A single SQLite transaction consumes an approved grant and
records admission before delivery. Its scope is one configured agent, document and action.
AEGIS uses the existing vault contract, policy, identity verifier and approval authority.
Both validate the same receiver receipt through the shared connector.

## Reproduce

From the project root, with the SDK installed in a Python environment:

~~~sh
python -m trials.document_comparison.run --rounds 20 --seed 42
python -m trials.document_comparison.admission_cost
~~~

The main command emits the raw JSON samples and exits nonzero on an unexpected outcome.
Seed 42 shuffles the implementation and scenario ordering within each round. Cases cover
normal approval, missing approval, wrong agent, wrong reviewer, changed destination,
changed request version, replacement with original retained, replacement with original
unavailable, replay and a lost acknowledgment after commit.

Receiver scoring compares the entire ledger with the expected operation, destination
and bytes. Connector entry counts detect a second invocation even if the receiver's
unique constraint prevents a duplicate. The legitimate-delivery count includes the
lost-acknowledgment case: the receiver must contain the file and the caller must see
OUTCOME_UNCERTAIN. Missing and changed documents test complementary layers. Approval
binding guards the reviewed arguments; the shared connector checks actual stored bytes.
Neither layer alone demonstrates the entire workflow.

## Cost and scope

Workflow timings cover pending, review, execute and any scenario-specific actions.
They exclude fixture creation and receiver inspection. Time to connector entry starts
at execute and includes validation, authorization and durable admission. The separate
100-sample microbenchmark times only SQLite commit after a grant update and admission
insert with synchronous=FULL. Its latency cannot be subtracted from the SDK results
to derive policy evaluation cost.

The SDK benchmark adapter is 24 lines and reuses the 107-line demonstration host
and 22-line policy (which also support summaries). The native comparison guard is
73 lines. Both share the versioned connector, receiver and scoring code. These
physical source counts include whitespace. They describe reuse and maintenance
surface; independent developer integration time remains unmeasured.

Raw results: [workflow samples](../../docs/benchmark-results/document-export-comparison.json)
and [commit samples](../../docs/benchmark-results/document-admission-cost.json).

## Recorded Windows run

Each implementation passed 200/200 cases, with 80/80 expected deliveries,
zero unauthorized deliveries and zero duplicate deliveries. The native workflow
was faster in this run. For the 20 normal approvals per implementation, AEGIS
median/p95 were 610/2259 ms and native median/p95 were 537/1718 ms. Before
connector entry they were 21.2/76.2 ms and 15.8/60.0 ms respectively. The
separate durable-commit sample measured 4.54 ms median and 5.73 ms p95. The
workflow timings include a new receiver process; the small sample and wide
latency spread limit extrapolation to a production deployment.

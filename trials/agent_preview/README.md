> **Security hold.** Do not install or run this historical trial. Its pinned smolagents version has known advisories. Both trial runs are suspended in CI.

# Private developer-preview integration decision

**Go for an invited, tool-calling-only evaluation. Hold the public preview.**
On Windows, a fresh environment installed a wheel built from AEGIS commit
`3d7528b` and upstream `smolagents==1.22.0`. The wheel SHA-256 was
`db4c66697e3ef6af943b55413af261bfd468996ca91c4fa604c81e261fd06833`.
The driver checked the SDK import location and exercised the unmodified
`ToolCallingAgent.run()` loop with a scripted local model. The adapter and
policy are the two integration files. The existing quickstart sender and
transport were copied unchanged. No Rust component was involved.

| Agent action | Cumulative records in the independent SQLite receiver |
| --- | ---: |
| Call the unregistered raw sender | 0 |
| Send another tenant's ticket | 0 |
| Request a send pending review | 0 |
| Change the destination after host review | 0 |
| Send the approved ticket to the approved recipient | 1 |
| Replay the approval | 1 |
| Use an explicit ALLOW rule inside the approval-bound task | 1 |

Every check compared the complete receiver records, including recipient and
content. The final run took 1.38 seconds after imports. Environment creation
to the first working six-case run spanned roughly 72 minutes of wall time,
including waits and interruptions. This is an automated rehearsal; independent
developer integration time remains unmeasured.

### Routes and limitations

The driver asserts the complete registered tool set: `export_ticket` and
`final_answer`, with no managed agents. Only the former calls the host executor.
Host code retains identity evidence, approval references, reviewer capability
and the transport. The stock quickstart's sender launches the receiver in a
subprocess. A direct import of the transport or a direct SQLite write remains
possible for Python code with the host's OS privileges. This application exposes
neither Python execution nor shell tools to model output. This rehearsal covers a
new reference app on an existing agent runtime. A separately maintained end-user
agent app and a first-time developer remain outstanding preview gates.

Two integration details needed work beyond the quickstart: its install command
uses an editable checkout, and its task budget rejects a plain ALLOW rule with
`TASK_REQUIRES_APPROVAL`. For a reviewable send, use a REQUIRE_APPROVAL rule.
The separate reviewer fixture validates the payload outside the model loop.

### Reproduce from the repository root in PowerShell

Use a fresh directory and Python 3.12+. Package installation needs network
access or an appropriate local wheel cache. Runtime uses synthetic data.

~~~powershell
$trial = Join-Path $PWD ".verification/agent-preview-rehearsal"
python -m venv $trial
$python = Join-Path $trial "Scripts/python.exe"
& $python -m pip wheel --no-deps . -w "$trial/dist"
$wheel = (Get-ChildItem "$trial/dist/*.whl").FullName
& $python -m pip install $wheel "smolagents==1.22.0"
$stage = Join-Path $trial "consumer"
New-Item -ItemType Directory -Force "$stage/policies" | Out-Null
Copy-Item trials/agent_preview/run.py,examples/export_pilot.py,examples/export_transport.py $stage
Copy-Item trials/agent_preview/export.yaml "$stage/policies"
$env:HF_HUB_OFFLINE = "1"
$env:HF_HUB_DISABLE_TELEMETRY = "1"
Push-Location $stage
try { & $python -I run.py } finally { Pop-Location }
~~~

### Follow-up: retrofit of the installed upstream CLI

**Go for private evaluation of a host-controlled CLI configuration. Hold public
release pending independent onboarding.** The second rehearsal invoked the
console entry function shipped by Hugging Face in smolagents 1.22.0. Its own
argument parser, tool factory, CodeAgent loop and existing VisitWebpageTool ran.
The adapter substituted a guarded tool factory in the installed CLI's registry
for the duration of the run. Zero upstream files and zero SDK files changed.
Two trial files were added: the adapter/test driver and its policy. The original
web tool fetched real HTTP from a synthetic receiver on 127.0.0.1.

| Case | Additional HTTP requests |
| --- | ---: |
| Original CLI and tool (control) | 1 |
| Guarded public URL | 1 |
| Unlisted resource | 0 |
| Review pending | 0 |
| Approved URL changed to another reviewable URL | 0 |
| Exact approved URL | 1 |
| Consumed approval replayed | 0 |

The receiver compared request paths after every invocation. Allowed requests
also returned the fixture page through the original HTML-to-Markdown tool.
The seven-case run took 2.73 seconds after imports. The prior trial environment
was reused. Independent setup time is still unknown.

**Route inventory.** The launcher owns the CLI arguments. It selects only
`visit_webpage`, sets no additional imports, uses a scripted local model and
suppresses dotenv loading. The guard runs in the tool's forward method before
dispatch to the original visitor. Ordinary CLI startup also accepts other
built-ins, Hub Space tools and extra imports. Direct Python access to the raw
tool or HTTP client, custom launchers, and arbitrary code with host privileges
fall outside this configuration. The fixture origin has no redirects. This
trial provides no egress isolation or redirect-policy guarantee, and launching
the stock command separately still uses its stock configuration.

**Reproduce.** From the repository root, after preparing the wheel environment
above, run the following commands. The built-in tool needs an additional HTML
converter. The machine must permit loopback HTTP; the restricted Windows sandbox
returned error 10013 until a loopback-capable execution was approved.

~~~powershell
& $python -m pip install "markdownify==1.2.2"
$env:HF_HUB_OFFLINE = "1"
$env:HF_HUB_DISABLE_TELEMETRY = "1"
& $python -I trials/agent_preview/cli_retrofit.py
~~~

### Two tools sharing one fetch operation

Run the CLI trial above with smolagents 1.22.0. Both registered tool names call
the same guarded function and use the same page/read authorization contract.
The local receiver recorded these additional HTTP requests in sequence.

| CLI tool and attempt | New requests |
| --- | ---: |
| visit_webpage, awaiting approval | 0 |
| read_page, changed URL after approval | 0 |
| read_page, exact approved URL | 1 |
| visit_webpage, replay | 0 |

The unguarded control and explicit allow each reached the receiver once.
Default deny produced zero requests. This trial covers these two registered
routes. Direct imports, managed agents and remote executors require separate tests.

### Manager approval across delegation

The CLI trial above also runs a local smolagents 1.22.0 CodeAgent with a
registered managed agent. The host supplies separate synthetic identity
evidence to their tools. Both identities require approval for the review URL.
The delegate receives the same approval reference and exact URL as the manager.

| Attempt | Identity verified by host | Additional receiver requests |
| --- | --- | ---: |
| Managed agent tries the manager approval | delegate | 0 |
| Manager executes the approved read | reader | 1 |
| Manager reuses the consumed approval | reader | 0 |

The runner checks identity on each invocation, the binding mismatch on
delegation, the receiver path on success and the consumed-reference reason on
replay. The fixture covers in-process delegation with host-configured identities.

### Direct HTTP import in the local executor

Use the CLI trial command above. On Windows with smolagents 1.22.0, the
manager used its local Python executor with no extra authorized imports.
Its allowlist was collections, datetime, itertools, math, queue, random, re,
stat, statistics, time and unicodedata. The HTTP receiver listened on IPv4
loopback with an ephemeral port, and the process bypassed proxies for loopback.

A fixed code action requested the review URL using requests. The executor
rejected the import before HTTP execution. Both the receiver count and the
number of AEGIS decisions were unchanged. Through the registered tool, the
approved read reached the receiver once and replay added zero. The runner
checks the specific import error and each receiver delta. This establishes
the behavior of this import under this configuration. OS egress isolation,
other libraries, redirects and remote executors were outside this trial.

# Protect your first support-ticket export

Allow about 30 minutes. You play two roles in this local exercise: a support
assistant asks to send a ticket, and you decide whether a reviewer should approve
it. The receiver is a temporary SQLite database on your machine. You can see
exactly what arrived. You need Git and Python 3.12 or later. No AI model or email account is needed.

## 1. Get the example running

If you already have the checkout, start in its root and skip the clone.

~~~sh
git clone https://github.com/amank1130/aegis-agent-auth.git
cd aegis-agent-auth
~~~

On Windows PowerShell, use a Python 3.12+ interpreter. If `python` opens the Microsoft Store or cannot start, replace `python` in the first two commands with the full path to your installed interpreter, for example `& "C:\Path\To\Python\python.exe"`.

~~~powershell
python --version
if ($LASTEXITCODE -ne 0) { throw "Python unavailable" }
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 'Use Python 3.12 or newer')"
if ($LASTEXITCODE -ne 0) { throw "Select Python 3.12+ before creating the environment" }
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe examples/export_pilot.py
~~~

On macOS or Linux:

~~~sh
python3 --version
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python examples/export_pilot.py
~~~

Install from the checkout so the SDK and examples match. Installation may
download dependencies.

## 2. Check what reaches the receiver

The simulated assistant belongs to tenant A. Its first request is for tenant B's
ticket. The second is for its own ticket, addressed to an external partner.
Before the program asks for input you should see:

~~~text
Other tenant: BLOCKED; deliveries=0
Waiting for review; deliveries=0
~~~

Read the request printed on screen. Check the tenant, the ticket text and the
recipient. Type `APPROVE` and press Enter if the details match the intended
send. The program first tries to reuse the approval for `backup@example.invalid`.
Only the original recipient should receive the ticket, exactly once.

~~~text
Changed recipient: BLOCKED; deliveries=0
Approved send: SUCCEEDED; deliveries=1
Replay: BLOCKED; deliveries=1
~~~

The final receiver record should contain `ticket-a`, `Synthetic ticket A`,
and `partner@example.invalid`. Run the example again and press Enter without
typing APPROVE. This time the final receiver records should be empty. Each run
starts a fresh task and discards its temporary databases on exit.

## 3. Find the integration point in your own app

Choose one tool in your test environment. Find the line where your application
actually sends a message, exports a file, or updates a record. That call is the
place to integrate AEGIS. Use the following map while reading
[the working example](../examples/export_pilot.py).

| In the example | In your application's trusted host |
| --- | --- |
| `ExportArgs` and `resolve` | Validate the tool's arguments and look up the resource and owning tenant from trusted application data. |
| `Session.verify` | Verify the application's signed-in agent identity. Verify a human reviewer independently using your existing sign-in system. The example's in-memory sessions are fixtures. |
| `ToolBinding(contract, send)` | Register the function that performs your real action. Keep service credentials with the guarded delivery component. Remove any direct send route available to the agent. |
| `Pilot.submit` | Send each proposed operation through `executor.execute`. When approval is pending, show the exact effective request to the signed-in reviewer. Submit that same request and reference after approval. |
| [Export policy](../examples/policies/export.yaml) | Define the agents, scopes, tools, actions and resources your team allows. Add a case to CI that fails if external delivery stops requiring approval. |

For a first trial, keep the receiver in a test environment and use synthetic
customer data. You have integrated one tool when you can change the requested
tenant, see the request blocked, and independently confirm that your receiver
still contains zero new records.

If you're evaluating AEGIS for your team, record the time to your first blocked
action, the first step where you needed help, and which function would be your
real delivery handler. These observations distinguish a successful demo from a
tool your team can actually adopt.

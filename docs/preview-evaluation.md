# Evaluate one document-send function

Use a sandbox app, synthetic documents and two local destinations. Start the timer
when you open the quickstart. Stop when your own function passes the checks below.

1. Choose an existing send function and register its guarded connector. Keep the
   send credential and reviewer identity in the trusted host. Trace every route
   to the original function, including background jobs.
2. Have the reviewer approve a particular document version and destination.
   AEGIS binds the approval to those arguments. Your connector must retrieve
   that version, verify its digest and send exactly the bytes it verified.
3. Change the destination after approval. Inspect both receivers for zero deliveries.
   Submit the unchanged approved request, then replay it. Verify that only the
   approved receiver contains the approved bytes, once.
4. Record elapsed time, where you needed help, SDK and host changes, and any
   route that still permits direct sending. Use counts and synthetic labels
   when sharing feedback. Keep credentials and document content private.

The bundled examples show both parts: examples/document_vault.py registers the
tools, and examples/versioned_vault.py selects and verifies bytes before delivery.

When a sender opens a file or archive, define which bytes the reviewer approves.
Read those bytes once, verify their digest and pass that same buffer to the sender.
Reopening a mutable path after verification can deliver different content.

## Independent evaluation

For the agent CLI exercise, use Windows PowerShell, Git, Python 3.12+,
and an account with read access to the private repository. Start your timer
before cloning. From a directory where `aegis-preview` does not yet exist, run:

~~~powershell
git clone https://github.com/amank1130/AEGIS.git aegis-preview
cd aegis-preview
git checkout --detach c3906db
git rev-parse --short HEAD
python --version
~~~

Expect `c3906db` from Git. Follow the two PowerShell blocks in the
[agent integration guide](../trials/agent_preview/README.md#reproduce-from-the-repository-root-in-powershell)
in the same session. Note the elapsed minutes when the first block passes.
For the first block, success
means the receiver contains exactly one approved ticket after replay. For the
second, the loopback server should see one request each for the upstream
control, explicitly allowed URL and approved URL, and zero for all four
blocked cases. Record the first instruction that required outside help.

For feedback, record the commit, OS, Python version, minutes to the first
passing run, whether the receiver counts matched, and the first unclear or
failed step. If you stopped early, record where. Use synthetic labels and omit
credentials, machine paths, and customer data. An evaluator can keep this
record locally until a private feedback channel is agreed.

An automated rerun in the clean Windows clone at `c3906db` passed both
seven-case exercises with AEGIS 0.1.0a3 and smolagents 1.22.0. The reference
app received exactly one ticket. The CLI receiver counted 1, 1, 0, 0, 0, 1, 0
additional requests in the order listed in the integration report. Both
drivers exited successfully, and `python -I -m pip check` reported no broken
requirements. This verifies the resulting installation. The original setup
timer was lost, so time to first success and independent usability remain open.

For the earlier two-route notification exercise, use the v0.1.0a2 private
release as its historical baseline. Choose a
sandbox app with a manual send and a background notification. Find the delivery
function they share and establish trusted identity in each worker. Bind approval
after the application has formatted the final payload. Check both inboxes after
each attempt on each route. Record the first point where you needed help.

The [ntfy rehearsal](../trials/ntfy/README.md) records the automated comparison.
A first-time developer can run the exercise before reading that report.

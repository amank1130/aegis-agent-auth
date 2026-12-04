# Local FastAPI demo

From the checkout, use an activated Python 3.12+ environment. In PowerShell:

~~~powershell
python -m pip install -e ".[demo,demo-test]"
$env:AEGIS_AGENT_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:AEGIS_HUMAN_KEY = python -c "import secrets; print(secrets.token_hex(32))"
python examples/http_demo.py
~~~

The launcher listens on 127.0.0.1:8000 in one process. Before starting the server,
prepare separate client shells with the agent and reviewer keys respectively.
Keep the reviewer key outside the agent process. Use synthetic data. Access logs
are disabled. Responses can contain sensitive review data or approval references.

In the agent shell:

~~~powershell
$url = 'http://127.0.0.1:8000'
$headers = @{Authorization="Bearer $env:AEGIS_AGENT_KEY"}
$request = @{request_id='demo'; audience='local-example'; agent=@{agent_id='reader'; scope='demo'}; tool='documents'; tool_revision='v1'; action='read'; resource=@{kind='document'; identifier='private'}; arguments=@{document_id='private'}}
$body = @{request=$request}
$pending = Invoke-RestMethod "$url/execute" -Method Post -Headers $headers -ContentType application/json -Body ($body | ConvertTo-Json -Depth 8)
~~~

Transfer the pending reference privately to the reviewer. In the reviewer shell:

~~~powershell
$url = 'http://127.0.0.1:8000'
$headers = @{Authorization="Bearer $env:AEGIS_HUMAN_KEY"}
$reference = Read-Host 'Pending reference'
$review = Invoke-RestMethod "$url/review" -Method Post -Headers $headers -ContentType application/json -Body (@{reference=$reference} | ConvertTo-Json)
$review.request | ConvertTo-Json -Depth 8
~~~

After inspecting the effective request, the reviewer can approve it explicitly:

~~~powershell
Invoke-RestMethod "$url/approve" -Method Post -Headers $headers -ContentType application/json -Body (@{reference=$reference; binding=$review.binding} | ConvertTo-Json)
~~~

Back in the agent shell:

~~~powershell
$body.reference = $pending.reference
Invoke-RestMethod "$url/execute" -Method Post -Headers $headers -ContentType application/json -Body ($body | ConvertTo-Json -Depth 8)
~~~

A private read returns HTTP 202 while pending and 200 on approved execution.
Submitting the consumed reference again returns 403. A fresh public read is
allowed directly and other document IDs are denied. Change both the resource
identifier and document_id when trying a different document. The handler returns
synthetic content. Admission and outcome events persist locally in
`.verification/http-demo.sqlite3`. Restarting invalidates outstanding grants.
An uncertain outcome requires manual investigation before retrying.

Run the HTTP checks with `python examples/test_http_demo.py`. The SDK regression
suite runs separately with `python -m unittest discover -s tests -t .`.

## Browser review

From the checkout, use Python 3.12+ with the demo dependencies installed
(`python -m pip install -e ".[demo]"`). In a trusted PowerShell terminal:

~~~powershell
$env:AEGIS_AGENT_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:AEGIS_HUMAN_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:AEGIS_AGENT_KEY
$env:AEGIS_HUMAN_KEY
python examples/http_demo.py
~~~

Keep this terminal private. Give each participant only their own key. Open
[the agent workspace](http://127.0.0.1:8000/workspace/agent) in one window and
[the reviewer workspace](http://127.0.0.1:8000/workspace/reviewer) in another.
Sign in with the first key as agent and the second as reviewer. Each page keeps
its key in memory until refresh or sign-out. Use the on-page Refresh button to
update the display without signing out.

1. Agent: choose the partner and click **Request export**. Reviewer: refresh,
   inspect the tenant, ticket, recipient and content, then click **Reject**.
   Agent: click **Send with approval**. The receiver still shows zero deliveries.
2. Agent: request a fresh export. Reviewer: refresh and click **Approve exact
   export**. The receiver stays empty until the agent submits it.
3. Agent: change the recipient to the backup address and click **Send with
   approval**. Delivery is blocked. Select the original partner and send again.
   The receiver now shows one ticket. Click send once more to see replay blocked.

The single-process localhost demo keeps one current request in view. Requesting
another replaces that selection. Each launch starts a fresh synthetic task and
receiver under the ignored .verification directory. Demo keys represent two
separate authenticated roles on a trusted machine. Use company sign-in and
isolated credentials when adapting the workflow to a real application.

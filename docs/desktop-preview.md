# AEGIS Preview for Windows
Extract the ZIP to a writable folder. On Windows x64, double-click **Start-AEGIS.cmd** or run `.\Start-AEGIS.cmd` in PowerShell. The ZIP includes its own Python runtime, Tk, and SDK dependencies. Launch works offline.

1. Select **Request ticket export**. The receiver should remain empty.
2. Open the reviewer view and inspect the synthetic ticket, tenant and recipient.
3. Choose **Approve and send**. One record should appear. Choose **Try again**. Replay should be blocked and the same single record should remain.
4. Close and reopen the app. Choose **Decline** in the reviewer view. The inbox should stay empty.

One local operator plays both roles. The review and delivery checks use the SDK, and the inbox and audit trail display separate SQLite records. Closing the window discards the session databases. This preview is for synthetic data and demonstrates one guarded tool. It does not provide multi-user authentication.

[Report your result](https://github.com/amank1130/aegis-agent-auth/issues/1) with the Windows version, and the first step where your result differed.

"""Local single-operator preview of the guarded support-ticket export."""

import sqlite3
import tempfile
import tkinter as tk
from contextlib import closing
from pathlib import Path
from tkinter import ttk

from export_pilot import Pilot, operation

from aegis import ApprovalReview


class Preview:
    def __init__(self, root, directory):
        self.root = root
        self.directory = directory
        self.pilot = Pilot(directory)
        self.request = operation()
        self.reference = None
        self.review = None
        root.title("AEGIS Preview")
        root.geometry("800x600")
        root.minsize(660, 560)
        root.configure(bg="#102c35")
        top = tk.Frame(root, bg="#102c35", padx=26, pady=16)
        top.pack(fill="x")
        tk.Label(
            top,
            text="AEGIS   /   Approval workspace",
            bg="#102c35",
            fg="white",
            font=("Segoe UI", 19, "bold"),
        ).pack(anchor="w")
        tk.Label(
            top,
            text="Local simulation   ·   Support ticket export",
            bg="#102c35",
            fg="#9edacb",
            font=("Segoe UI", 11),
        ).pack(anchor="w")
        body = ttk.Frame(root, padding=(26, 14))
        body.pack(fill="both", expand=True)
        self.title = ttk.Label(body, font=("Segoe UI", 18, "bold"))
        self.title.pack(anchor="w")
        self.details = ttk.Label(body, wraplength=610, justify="left")
        self.details.pack(anchor="w", pady=8)
        self.actions = ttk.Frame(body)
        self.actions.pack(anchor="w", pady=(0, 12))
        self.inbox = ttk.LabelFrame(body, text="Receiver inbox", padding=10)
        self.inbox.pack(fill="x")
        self.delivery = ttk.Label(self.inbox)
        self.delivery.pack(anchor="w")
        ttk.Label(body, text="Audit trail", font=("Segoe UI", 12, "bold")).pack(
            anchor="w", pady=(12, 4)
        )
        self.events = tk.Listbox(body, height=7, bg="white", borderwidth=1, activestyle="none")
        self.events.pack(fill="both", expand=True)
        self.show(
            "Agent workspace",
            "Support wants to send Synthetic ticket A to partner@example.invalid.",
            [("Request ticket export", self.request_export)],
        )

    def show(self, heading, details, actions):
        self.title.configure(text=heading)
        self.details.configure(text=details)
        for child in self.actions.winfo_children():
            child.destroy()
        for label, callback in actions:
            ttk.Button(self.actions, text=label, command=callback).pack(side="left", padx=(0, 8))
        records = self.pilot.records()
        self.delivery.configure(
            text="No deliveries"
            if not records
            else "\n".join(
                f"{i}.  {r['ticket']}   ·   {r['content']}   →   {r['recipient']}"
                for i, r in enumerate(records, 1)
            )
        )
        with closing(sqlite3.connect(self.directory / "audit.sqlite3")) as db:
            rows = db.execute("SELECT sequence, kind FROM audit_events ORDER BY sequence")
            self.events.delete(0, "end")
            for sequence, kind in rows:
                self.events.insert("end", f"  {sequence:02}    {kind}")
        self.events.yview_moveto(1)

    def request_export(self):
        result = self.pilot.submit(self.request)
        self.reference = result.approval_reference
        if not self.reference:
            self.show(result.status.value, "The executor returned without a pending reference.", [])
            return
        self.show(
            "Waiting for approval",
            "The request is pending. Open the reviewer view to inspect it.",
            [("Open reviewer view", self.inspect)],
        )

    def inspect(self):
        self.review = self.pilot.authority.review(
            self.reference, authentication=self.pilot.human.evidence
        )
        if not isinstance(self.review, ApprovalReview):
            self.show("Review unavailable", "Close and restart to begin a new session.", [])
            return
        req = self.review.request
        args = req.arguments.to_dict()
        self.show(
            "Reviewer workspace",
            f"{req.agent.agent_id} requests {req.tool}.{req.action} ({req.tool_revision})\n"
            f"{args['ticket']}   ·   {args['tenant']}   ·   {args['content']}\n"
            f"Send to {args['recipient']}",
            [
                ("Approve and send", lambda: self.decide(True)),
                ("Decline", lambda: self.decide(False)),
            ],
        )

    def decide(self, approve):
        method = self.pilot.authority.approve if approve else self.pilot.authority.reject
        decision = method(
            self.reference,
            authentication=self.pilot.human.evidence,
            expected_binding=self.review.binding,
        )
        if decision.state.value != "APPROVED":
            self.show(
                decision.state.value, "No send was submitted. Close and reopen to start again.", []
            )
            return
        outcome = self.pilot.submit(self.request, self.reference)
        if outcome.status.value == "SUCCEEDED":
            self.show(
                "Ticket delivered",
                "Try the same request with its consumed approval.",
                [("Try again", self.replay)],
            )
        else:
            self.show(
                outcome.status.value, "Inspect the receiver inbox before taking further action.", []
            )

    def replay(self):
        outcome = self.pilot.submit(self.request, self.reference)
        self.show(
            "Replay " + outcome.status.value.lower(),
            "The inbox below is read directly from the receiver database.",
            [],
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="aegis-preview-") as directory:
        root = tk.Tk()
        Preview(root, Path(directory))
        root.mainloop()

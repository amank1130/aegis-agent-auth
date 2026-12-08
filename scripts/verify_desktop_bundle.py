"""Run with the extracted preview's runtime/python.exe -I after building the ZIP."""

import sys
import tempfile
import tkinter as tk
from pathlib import Path

from desktop_preview import Preview


def verify(approve):
    with tempfile.TemporaryDirectory() as directory:
        root = tk.Tk()
        try:
            app = Preview(root, Path(directory))

            def click(label, heading, count):
                button = next(b for b in app.actions.winfo_children() if b.cget("text") == label)
                button.invoke()
                root.update()
                assert app.title.cget("text") == heading, app.title.cget("text")
                assert len(app.pilot.records()) == count, app.pilot.records()
                print(heading, count, flush=True)

            click("Request ticket export", "Waiting for approval", 0)
            click("Open reviewer view", "Reviewer workspace", 0)
            if approve:
                click("Approve and send", "Ticket delivered", 1)
                click("Try again", "Replay blocked", 1)
                assert any("ADMISSION" in row for row in app.events.get(0, "end"))
            else:
                click("Decline", "REJECTED", 0)
        finally:
            root.destroy()


if __name__ == "__main__":
    bundle = Path(sys.executable).resolve().parent.parent
    assert all(Path(entry).resolve().is_relative_to(bundle) for entry in sys.path)
    tcl = tk.Tcl()
    assert Path(tcl.eval("info library")).resolve().is_relative_to(bundle)
    verify(True)
    verify(False)

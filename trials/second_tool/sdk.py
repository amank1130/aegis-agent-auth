from pathlib import Path

from examples.registered_tools import registered_tools
from trials.document_comparison.run import SDK


def build(root, export, refund, restricted):
    policies = Path(__file__).resolve().parents[2] / "examples" / "policies"
    policy = (policies / "vault-refunds.yaml").read_text()
    if restricted:
        policy = policy.replace("[customer-a, customer-b]", "[customer-a]")
    return SDK(root, export, additional_bindings=registered_tools(refund), policy_text=policy)

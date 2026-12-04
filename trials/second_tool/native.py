from trials.document_comparison.native import Native


class NativeWithRefund(Native):
    def __init__(self, root, export, refund, restricted):
        super().__init__(root, export)
        self.refund = refund
        self.accounts = {"order-a": "customer-a"}
        if not restricted:
            self.accounts["order-b"] = "customer-b"

    def resolve(self, req):
        if req["tool"] != "refund":
            return super().resolve(req)
        args = req["arguments"]
        order = args.get("order")
        if (
            req["action"] == "post"
            and set(args) == {"order", "cents"}
            and type(order) is str
            and order in self.accounts
            and type(args["cents"]) is int
            and 0 < args["cents"] <= 10000
            and req["resource"] == {"kind": "customer", "identifier": self.accounts[order]}
        ):
            return self.refund
        return None

    def pending(self, req):
        return super().pending(req) if self.resolve(req) is not None else None

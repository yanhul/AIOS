"""L2 reference adapter. No raw DB, keys or arbitrary provider selection."""


class FixtureBroker:
    def __init__(self, kernel):
        self.kernel = kernel

    def dispatch(self, signed_request):
        # Only the kernel's built-in transactionally committed fixture exists.
        # A live external adapter cannot reuse this claim of atomicity.
        return self.kernel.dispatch_fixture(signed_request)

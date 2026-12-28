# PAIRING-TEST ONLY (feat/0.6-traces x CIRISAgent trace/action-chain-320):
# the agent builds `ciris_server.LensClient(...)` without a stamp; this build
# is on persist 62.0.0, whose rule stamps 3.1.1, while the 3.2.0 format pins
# trace_schema_version "3.2.0". Inject the documented kwarg override, nothing
# else. Active only when CIRIS_PAIRING_STAMP is set.
import os

if os.environ.get("CIRIS_PAIRING_STAMP"):
    import ciris_server as _cs

    _Real = _cs.LensClient

    def LensClient(*args, **kwargs):  # noqa: N802 - the name the agent imports
        kwargs.setdefault("trace_schema_version", os.environ["CIRIS_PAIRING_STAMP"])
        return _Real(*args, **kwargs)

    _cs.LensClient = LensClient

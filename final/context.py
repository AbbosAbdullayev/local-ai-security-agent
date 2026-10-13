"""
The analysis unit handed to the verifier.

Method B builds this directly from a function (and, for library-scanner candidates,
from the flagged call site), so only the dataclass is needed here — the Method-A
call-graph context builder is not part of the winner.
"""
from dataclasses import dataclass, field


@dataclass
class Package:
    candidate: object = None          # unused in Method B (kept for call compatibility)
    function: object = None           # the Function the finding lives in
    data_origin: str = ""             # where the data appears to come from
    callers: list = field(default_factory=list)
    callees: list = field(default_factory=list)
    context_code: str = ""            # the code the verifier reads

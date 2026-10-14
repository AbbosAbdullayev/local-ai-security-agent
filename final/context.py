"""
The unit handed to the verifier: a finding plus the code it lives in.
"""
from dataclasses import dataclass, field


@dataclass
class Package:
    candidate: object = None          # kept for call compatibility
    function: object = None           # the function the finding lives in
    data_origin: str = ""             # where the data appears to come from
    callers: list = field(default_factory=list)
    callees: list = field(default_factory=list)
    context_code: str = ""            # the code the verifier reads

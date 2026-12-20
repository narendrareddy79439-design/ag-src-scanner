from dataclasses import dataclass

CAPABILITY_SET = ("NET_EGRESS", "PROC_EXEC", "ENV_READ", "CRED_PATH", "OBF_EVAL")
ESCALATE_CAPS = {"NET_EGRESS", "PROC_EXEC", "CRED_PATH", "OBF_EVAL"}


@dataclass
class Thresholds:
    tau_H: float = 0.55
    tau_D: float = 0.50
    alpha: float = 0.45   # DNS sinkhole beacon weight
    beta: float = 0.55    # Exfiltration chain weight
    gamma: float = 0.60   # CE-TWP Evasion-Sensitivity weight
    sandbox_timeout_sec: int = 15

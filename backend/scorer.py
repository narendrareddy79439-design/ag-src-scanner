from .config import Thresholds


def reconcile_verdict(
    contract: dict,
    c_dyn: list,
    s_dns: int,
    r_chain: int,
    canary_seeded: bool,
    time_warp: bool,
    fired_only_in_run_b: bool,
    cfg: Thresholds,
) -> dict:
    s1 = contract["stage1_static"]
    static_caps = set(s1["C_static"])
    escalated = bool(contract["routing"]["escalate_to_sandbox"])

    dyn_caps = sorted(set(c_dyn))
    silent_caps = sorted(set(dyn_caps) - static_caps)

    if escalated:
        div_ratio = len(silent_caps) / max(1, len(dyn_caps))
        e_evade = (1.0 if (canary_seeded or time_warp) else 0.7) if fired_only_in_run_b else 0.0
        delta_contract = round(div_ratio + cfg.alpha * s_dns + cfg.beta * r_chain, 2)
        delta_total = round(delta_contract + cfg.gamma * e_evade, 2)
        if delta_total >= cfg.tau_D or (s_dns == 1 and r_chain == 1):
            verdict = "MALICIOUS"
            reason = (
                f"Delta_total={delta_total:.2f} >= {cfg.tau_D:.2f} "
                f"({len(silent_caps)} silent cap(s), S_dns={s_dns}, R_chain={r_chain}, E_evade={e_evade:.2f})"
            )
        else:
            verdict = "CLEARED BENIGN"
            reason = f"Escalated & verified: Delta_total={delta_total:.2f} < {cfg.tau_D:.2f}."
    else:
        e_evade = 0.0
        delta_contract = 0.0
        delta_total = 0.0
        verdict = "FAST-PASS BENIGN"
        reason = "Clean Stage 1 contract; skipped Docker sandbox."

    if "CRED_PATH" in static_caps or ("PROC_EXEC" in static_caps and "NET_EGRESS" in static_caps):
        gd_verdict = "MALICIOUS / WARN"
    elif "OBF_EVAL" in static_caps:
        gd_verdict = "SUSPICIOUS (BLIND)"
    else:
        gd_verdict = "BENIGN"

    return {
        **contract,
        "guarddog_baseline": gd_verdict,
        "stage2_reconciliation": {
            "escalated": escalated,
            "C_dyn": dyn_caps,
            "silent_escalations": silent_caps,
            "S_dns": s_dns,
            "R_chain": r_chain,
            "ce_twp": {
                "canary_seeded": canary_seeded,
                "time_warp": time_warp,
                "fired_only_in_run_b": fired_only_in_run_b,
                "E_evade": round(e_evade, 2),
            },
            "delta_contract": delta_contract,
            "delta_total": delta_total,
            "tau_delta": cfg.tau_D,
            "verdict": verdict,
            "reason": reason,
        },
    }

def evaluate(findings, threshold=7.0, unscored_blocks=True):
    blocking = [f for f in findings if (f["cvss"] is not None and f["cvss"] >= threshold)]
    unknown = [f for f in findings if f["cvss"] is None]
    passed = not blocking and not (unscored_blocks and unknown)
    worst = max((f["cvss"] for f in findings if f["cvss"] is not None), default=None)
    return {"passed": passed, "threshold": threshold, "blocking": [f["id"] for f in blocking],
            "unscored": [f["id"] for f in unknown], "worst": worst,
            "reason": ("No vulnerability at or above CVSS %.1f." % threshold) if passed else
                      (f"{len(blocking)} vulnerabilit{'y' if len(blocking) == 1 else 'ies'} at or above CVSS {threshold:.1f}"
                       + (f", {len(unknown)} without a score" if unscored_blocks and unknown else "") + ".")}

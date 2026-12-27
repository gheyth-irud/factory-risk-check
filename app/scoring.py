"""Simplified risk scoring and maintenance advice."""


def _validate(severity, criticality, reachability):
    if isinstance(criticality, bool) or not isinstance(criticality, int):
        raise ValueError("criticality must be an integer from 1 to 5")
    if not 1 <= criticality <= 5:
        raise ValueError("criticality must be an integer from 1 to 5")
    try:
        severity = float(severity)
        reachability = float(reachability)
    except (TypeError, ValueError) as exc:
        raise ValueError("severity and reachability must be numbers") from exc
    if not 0.0 <= severity <= 10.0:
        raise ValueError("severity must be between 0 and 10")
    if not 0.2 <= reachability <= 1.0:
        raise ValueError("reachability must be between 0.2 and 1.0")


def risk_score(severity, criticality, reachability):
    """Return severity x criticality x reachability x 2, rounded to one decimal."""
    _validate(severity, criticality, reachability)
    score = float(severity) * criticality * float(reachability) * 2
    return round(score, 1)


def risk_band(score):
    """Group scores into simple dashboard bands."""
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def recommended_action(severity):
    """Give a short first action for the maintenance team."""
    severity = float(severity)
    if severity >= 9.0:
        return "Check firmware now. Test the update in the next maintenance window."
    if severity >= 7.0:
        return "Check firmware. Plan the update for the next maintenance window."
    return "Review the advisory. Update in a planned maintenance window."

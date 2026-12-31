"""URL checks. Reuses Part 1's rules so there is only one version of them."""
from Risk.severity import domain_of, level_for_score, registrable_domain, url_signals

POINTS = {"Low": 10, "Moderate": 18, "High": 30, "Critical": 45}


def check_urls(urls: list[str]) -> list[dict]:
    out = []
    cleaned = (u.strip() for u in urls)
    for url in dict.fromkeys(u if "://" in u else f"https://{u}" for u in cleaned if u):
        signals = url_signals(url)
        score = min(100, sum(POINTS.get(s.get("severity"), 0) for s in signals))
        out.append({"url": url, "domain": registrable_domain(domain_of(url)),
                    "risk_score": score, "risk_level": level_for_score(score), "signals": signals})
    return out

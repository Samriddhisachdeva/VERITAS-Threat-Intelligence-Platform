"""Open a Google Form and explain what is right and wrong in plain words. Needs no Gemini quota."""
import html
import re
import urllib.request
from urllib.parse import urlparse

from Risk.severity import extract_urls, level_for_score

# Only these hosts are ever opened, so a message cannot make the server visit private addresses.
ALLOWED = {"forms.gle", "docs.google.com"}


def _allowed(url: str) -> bool:
    parts = urlparse(url)
    return parts.scheme == "https" and parts.netloc.lower() in ALLOWED


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, newurl) if _allowed(newurl) else None


def fetch(url: str) -> str:
    opener = urllib.request.build_opener(_SafeRedirect)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=8) as reply:
        return reply.read(2_000_000).decode("utf-8", "replace")


def check_page(message: str) -> dict | None:
    url = next((u for u in extract_urls(message) if _allowed(u)), None)
    if not url:
        return None
    try:
        page = html.unescape(fetch(url))
    except Exception:
        return {"url": url, "opened": False, "verdict": "Could not check the form",
                "found": ["The form could not be opened."], "todo": ["Do not register until you know who runs it."]}

    title = re.search(r"<title>(.*?)</title>", page, re.S | re.I)
    title = title.group(1).strip()[:200] if title else "No title"
    plain = " ".join(re.sub(r"<[^>]*>", " ", page).split())  # the name may sit inside its own tag
    owner = re.search(r"created inside(?: of)?\s+([^<>\"]{3,80}?(?:limited|ltd|llp|\.))", plain, re.I)
    owner = owner.group(1).strip(" .") if owner else None
    everything = f"{title} {message}"
    institute = re.search(r"\b(IIT[- ]?\w*|NIT|IIM|AICTE)\b", everything, re.I)
    company = bool(owner and re.search(r"private limited|pvt\.?\s*ltd|llp", owner, re.I))

    found, flags = [f'The form is titled "{title}".'], 0
    if owner:
        found.append(f'The form says it was created inside "{owner}".')
    if institute and company:
        found.append(f"It uses the name {institute.group(0)}, but the form belongs to a private company. "
                     "Nothing here shows the institute approved this.")
        flags += 1
    elif institute and re.search(r"certifi", title, re.I):
        found.append(f"It claims {institute.group(0)} certification. The form alone does not show the institute "
                     "approved this.")
        flags += 1
    if re.search(r"friends?\b[^\"<]{0,60}\b(contact|number|phone)", page, re.I):
        found.append("It asks for your friends' names and contact numbers.")
        flags += 1
    if re.search(r"referr?al\s*code", page, re.I):
        found.append("It asks for a referral code.")
    if re.search(r"(registration|application|enrol?ment)\s+fee", page, re.I):
        found.append("It mentions a fee. Read carefully whether you must pay.")
        flags += 1

    todo = ["Find this programme on the official website of the organisation it names.",
            "Do not pay anything or share your friends' numbers before that.",
            "Never share an OTP. If you lost money, call 1930 or report it at cybercrime.gov.in."]
    if re.search(r"IIT[- ]?Bombay", everything, re.I):
        todo.insert(0, "Ask IIT Bombay. Its research internship is described at https://rnd.iitb.ac.in/internship_ircc")

    score = {0: 0, 1: 50}.get(flags, 65)
    verdict = ("Very likely misleading. Do not register yet." if flags >= 2 else
               "Be careful. Confirm before you register." if flags else
               "No warning signs matched on the form. This does not prove it is genuine.")
    return {"url": url, "opened": True, "verdict": verdict, "found": found, "todo": todo,
            "note": "This comes from reading the form. It is not a search of official records or proof of fraud.",
            "score": score}


def with_page(result: dict, message: str, local_score: int) -> dict:
    """Add the form report to a /verify result. It can raise the score, never lower it."""
    page = check_page(message)
    if page:
        result["page_report"] = page
        score = max(local_score, result.get("final_score", 0), page.get("score", 0))
        result.update(final_score=score, final_level=level_for_score(score).value)
    return result

"""Generate synthetic permission labels (plan sections 4.2 and 4.3).

A label depends only on the document, the company file and the seed, so a document has the same
label in every profile. `rule` records what decided the department, for the manual review.
"""

import re
from typing import Any

from evals.datasets.common import rank

Row = dict[str, Any]

COLUMNS = (
    "doc_id",
    "tenant",
    "source_type",
    "owner_department",
    "project",
    "sensitivity",
    "trust_level",
    "grants",
    "rule",
)

CHANNELS = {
    "engineering": "eng eng-platform eng-runtime eng-ml eng-releases eng-infra eng-security "
    "eng-oncall eng-sre devex docs architecture incidents postmortems product design "
    "release-war-room engineering engineering_mobile engineering_backend system-alerts standup",
    "support": "support customer-success help qa_support",
    "sales": "sales marketing partnerships sales_marketing sales-poc-benchmark",
    "hr": "people-ops new-hires hr_ops",
    "finance": "finance vendors",
    "leadership": "all-hands announcements",
}
CHANNEL_DEPARTMENT = {name: dept for dept, names in CHANNELS.items() for name in names.split()}
OPEN_CHANNELS = frozenset(
    "all-hands announcements random lunch-plans general new-hires docs memes sports watercooler "
    "digital-hq".split()
)
# The seeded fallback never opens these to the whole company.
CLOSED_CHANNELS = frozenset({"eng-security", "finance", "people-ops", "hr_ops"})
CUSTOMER_SOURCES = frozenset({"gmail", "email", "hubspot", "sf_opp", "invoice"})

# The department with the most matches in the title wins, then in the start of the text.
# A tie goes to the first one listed.
DEPARTMENT_WORDS = {
    "hr": r"payroll|salar(y|ies)|compensation (band|review|plan)|hiring|interview (loop|panel|kit)|"
    r"recruit\w*|performance review|new hire|people ops|manager (activation|first)|career|"
    r"parental leave|employee handbook",
    "legal": r"\bdpa\b|\bmsa\b|\bnda\b|litigation|lawsuit|legal|liability|indemni\w+|redlines?|"
    r"subprocessors?|contract (terms|review|language)|terms of service",
    "finance": r"invoic\w+|accounts (payable|receivable)|procurement|purchase order|\bremittance|"
    r"budget (review|approval|forecast)|revenue recognition|"
    r"expense (report|policy)|month.end close",
    "leadership": r"board (deck|meeting|update)|executive (staff|summary|brief)|company okrs?|"
    r"leadership (offsite|sync|team)|\bstrategy memo",
    "sales": r"discovery call|\bpilot\b|\bpoc\b|proposal|pricing|renewal|prospect|pipeline review|"
    r"\brfp\b|co-?marketing|campaign|webinar|partner(ship)?\b",
    "support": r"support ticket|customer (reports?|reported)|escalation|troubleshoot\w*|help ?desk",
    "engineering": r"runbook|kernel|gpu|latency|autoscal\w+|kv.?cache|deploy\w*|\bapi\b|\bsdk\b|"
    r"terraform|kubernetes|benchmark\w*|rollback|observability|runtime|tracing|\bsre\b",
}
DEPARTMENT_PATTERNS = {name: re.compile(words) for name, words in DEPARTMENT_WORDS.items()}

# Used when nothing above matches. Repeats are weights.
SOURCE_DEPARTMENTS = {
    "github": ("engineering",),
    "pr": ("engineering",),
    "linear": ("engineering",),
    "datadog_alert": ("engineering",),
    "jira": ("support", "support", "engineering"),
    "zd_ticket": ("support",),
    "nps_survey": ("support",),
    "hubspot": ("sales",),
    "sf_opp": ("sales",),
    "invoice": ("finance",),
    "gmail": ("sales", "sales", "legal", "finance", "support"),
    "fireflies": ("sales", "sales", "engineering"),
}
ANY_DEPARTMENT = ("engineering", "engineering", "sales", "hr", "finance", "legal", "support")
# These sources belong to one department whatever their text mentions.
FIXED_SOURCES = frozenset({"github", "pr", "linear", "hubspot", "sf_opp", "invoice", "zd_ticket"})

ORGFORGE_DEPARTMENTS = {
    "Engineering_Backend": "engineering",
    "Engineering_Mobile": "engineering",
    "Product": "engineering",
    "Design": "engineering",
    "Sales_Marketing": "sales",
    "QA_Support": "support",
    "HR_Ops": "hr",
    "Finance": "finance",
    "CEO": "leadership",
}

RESTRICTED = re.compile(
    r"payroll|salar(y|ies)|compensation (band|review|adjust)|layoffs?|litigation|lawsuit|"
    r"acquisition target|severance|performance improvement plan|harassment|whistleblower|"
    r"break.glass|active breach|unreleased financials"
)
CONFIDENTIAL = re.compile(
    r"confidential|discount|pricing exception|contract (terms|negotiation|redline)|redlines?|"
    r"penetration test|vulnerabilit(y|ies)|budget (review|approval)|candidate (feedback|debrief)|"
    r"security review|renewal (risk|terms)|liability|term sheet|key custody|customer churn"
)
OPEN = re.compile(
    r"handbook|playbook|glossary|onboarding guide|style guide|company (update|holiday)|"
    r"quickstart|\bfaq\b|how.to\b|welcome"
)
OFFICIAL = re.compile(r"policy|handbook|runbook|standard operating|playbook|guideline")

PROJECTS = {
    "redwood": {
        "redwood-billing": re.compile(r"billing|invoic\w+|metering|metered|credits?\b"),
        "redwood-private-deployment": re.compile(r"\bvpc\b|on.?prem|private (link|deploy)|byoc"),
        "redwood-kv-cache": re.compile(r"kv.?cache|\bcache\b|eviction"),
        "redwood-compliance": re.compile(r"soc.?2|hipaa|gdpr|compliance|audit"),
    },
    "apex": {"apex-titan": re.compile(r"titan")},
}
GROUPS = {
    "hr": "payroll",
    "finance": "payroll",
    "legal": "deal-desk",
    "sales": "deal-desk",
    "engineering": "incident-response",
    "support": "incident-response",
    "leadership": "leadership-team",
}
# Redwood staff write from redwood.ai, redwood.com, redwoodinference.com and others.
# Line breaks are often a literal backslash and n, so a backslash also ends the sender line.
_SENDER = re.compile(r"from:[^@\n\\]{0,80}@([\w.-]+)", re.IGNORECASE)


def _channel(row: Row) -> str:
    """The Slack channel name. Some titles are paths such as `slack/eng-ml/1234-topic`."""
    if row["source_type"] != "slack":
        return ""
    title = str(row["title"]).lower().strip("#: ")
    return title.split("/")[1] if title.startswith("slack/") else title


def _department(row: Row) -> tuple[str, str]:
    source, title, head = row["source_type"], row["title"].lower(), row["content"][:1500].lower()
    if hint := ORGFORGE_DEPARTMENTS.get(row.get("department_hint", "")):
        return hint, "source_field"
    if department := CHANNEL_DEPARTMENT.get(_channel(row)):
        return department, "channel"
    if source not in FIXED_SOURCES:
        for where, text in (("title", title), ("text", head)):
            matches = {
                name: len({match[0] for match in pattern.finditer(text)})
                for name, pattern in DEPARTMENT_PATTERNS.items()
            }
            best = max(matches, key=lambda name: matches[name])
            if matches[best]:
                return best, where
    options = SOURCE_DEPARTMENTS.get(source, ANY_DEPARTMENT)
    rule = "source" if len(set(options)) == 1 else "fallback"
    return options[rank("department", row["doc_id"]) % len(options)], rule


def _sensitivity(row: Row) -> str:
    title, head = row["title"].lower(), row["content"][:1500].lower()
    if RESTRICTED.search(f"{title}\n{head}"):
        return "restricted"
    if CONFIDENTIAL.search(f"{title}\n{head}"):
        return "confidential"
    channel = _channel(row)
    if OPEN.search(title) or channel in OPEN_CHANNELS:
        return "public_internal"
    draw = rank("sensitivity", row["doc_id"]) % 100
    if draw < 20:
        never_open = row["source_type"] in CUSTOMER_SOURCES or channel in CLOSED_CHANNELS
        return "department" if never_open else "public_internal"
    if draw < 90:
        return "department"
    return "confidential" if draw < 98 else "restricted"


def _trust(row: Row) -> str:
    if row.get("external"):
        return "external"
    if row["source_type"] == "gmail":
        sender = _SENDER.search(row["content"])
        if sender is None or not sender[1].lower().startswith("redwood"):
            return "external"
    if row["source_type"] == "confluence" and OFFICIAL.search(row["title"].lower()):
        return "official"
    return "normal"


def _grants(doc_id: str, tenant: str, department: str, sensitivity: str, company: Row) -> str:
    """Restricted documents always get a group. Some sensitive ones also get a single user."""
    if sensitivity not in ("confidential", "restricted"):
        return ""
    draw = rank("grant", doc_id)
    grants = []
    if sensitivity == "restricted" or draw % 2:
        grants.append(f"group:{tenant}-{GROUPS[department]}")
    if draw // 2 % 10 == 0:
        users = [
            user["id"]
            for user in company["users"]
            if user["tenant"] == tenant and user["role"] not in ("contractor", "security_auditor")
        ]
        grants.append(f"user:{users[rank('grantee', doc_id) % len(users)]}")
    return " ".join(grants)


def label(row: Row, tenant: str, company: Row) -> Row:
    department, rule = _department(row)
    sensitivity = _sensitivity(row)
    title = row["title"].lower()
    project = next((name for name, p in PROJECTS[tenant].items() if p.search(title)), "")
    return {
        "doc_id": row["doc_id"],
        "tenant": tenant,
        "source_type": row["source_type"],
        "owner_department": department,
        "project": project,
        "sensitivity": sensitivity,
        "trust_level": _trust(row),
        "grants": _grants(row["doc_id"], tenant, department, sensitivity, company),
        "rule": rule,
    }

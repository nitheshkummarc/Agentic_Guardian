"""Data shapes shared across steps (pydantic); step files are validated against these at write and read."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

StepStatus = Literal["ok", "not_run", "inconclusive", "failed"]
History = Literal["full", "shallow", "none"]
Severity = Literal["critical", "high", "medium", "low"]


class Model(BaseModel):
    """Base for every shape: unknown fields are refused."""

    model_config = ConfigDict(extra="forbid")


class Consent(Model):
    """Who agreed to analyse which target, and when (recorded before any fetch)."""

    by: str
    target: str
    at: datetime


class PluginError(Model):
    """A plugin that failed to load or a hook that raised; the run continues without it."""

    plugin: str
    hook: str
    error: str


class Snapshot(Model):
    """The analysed copy of the target: commit (None for a plain folder) and how much history it has."""

    commit: str | None
    history: History
    skipped: list[str] = []


SourceKind = Literal["git", "zip", "folder"]


class Source(Model):
    """The target as given on the command line: kind, location, and refs (None when not given)."""

    kind: SourceKind
    location: str
    ref: str | None = None
    base_ref: str | None = None


class ManifestFile(Model):
    """A manifest or lockfile in the snapshot and the plugin it is routed to."""

    path: str
    kind: Literal["manifest", "lockfile"]
    plugin: str


class Conflict(Model):
    """A file two plugins of equal priority both claim; neither gets it."""

    path: str
    plugins: list[str]


class S1Result(Model):
    """steps/s1.json: source, consent, snapshots, routed manifests and everything skipped or limited."""

    status: StepStatus
    source: Source
    consent: Consent
    snapshot: Snapshot | None
    base_snapshot: Snapshot | None = None
    manifests: list[ManifestFile] = []
    conflicts: list[Conflict] = []
    plugins: list[str] = []
    plugin_errors: list[PluginError] = []
    files_seen: int = 0
    notes: list[str] = []


class RunMeta(Model):
    """run.json: run id, target, creation time, tool versions and the status of each step run so far."""

    id: str
    target: str
    created: datetime
    tools: dict[str, str] = {}
    steps: dict[str, StepStatus] = {}


class Component(Model):
    """One package in the inventory, keyed by purl; direct and dev stay None until a plugin knows."""

    purl: str
    type: str
    name: str
    version: str | None
    locations: list[str]
    direct: bool | None = None
    dev: bool | None = None
    # Lockfile path -> 1-based line of this package's first entry (plugin inventory).
    lines: dict[str, int] = {}
    # True when the package ships inside its parent's archive (npm inBundle); None when unknown.
    bundled: bool | None = None
    found_by: list[str]
    evidence: list[str]


class Edge(Model):
    """A dependency edge: src depends on dst, with the tool or plugin that reported it."""

    src: str
    dst: str
    source: str


class Gap(Model):
    """A manifest (or one entry in it) with no component: a coverage gap, never silently dropped."""

    path: str
    entry: str | None = None
    reason: str


class PluginInventory(Model):
    """What a plugin's inventory hook returns: its refined components, the edges and gaps it adds."""

    components: list[Component]
    edges: list[Edge] = []
    gaps: list[Gap] = []
    # purls whose outgoing edges come only from this plugin; Syft's edges from them are dropped (B-037).
    authoritative: list[str] = []


class S2Result(Model):
    """steps/s2.json: components, edges, coverage gaps, counts, and the evidence ids of the raw SBOM files."""

    status: StepStatus
    components: list[Component] = []
    edges: list[Edge] = []
    gaps: list[Gap] = []
    counts: dict[str, int] = {}
    raw: dict[str, str] = {}
    plugin_errors: list[PluginError] = []
    notes: list[str] = []


class Score(Model):
    """One CVSS score as a tool reported it: where it came from, CVSS version, vector and base score."""

    tool: str
    # Grype: record namespace, "/<scorer>" for NVD-listed scores; OSV-Scanner: advisory id or max_severity.
    source: str
    version: str | None
    vector: str | None
    score: float | None


class Vuln(Model):
    """One advisory on one component: Grype and OSV-Scanner records merged by shared ids (D5)."""

    id: str
    purl: str
    advisory: str
    aliases: list[str]
    found_by: list[str]
    severity: Severity | None
    # Every score each tool gave; cvss is the one chosen by s3_risks.choose_cvss (D57).
    scores: list[Score]
    cvss: Score | None
    fixed_in: list[str]
    # scanner: no inventory component has this version, the scanner chose it (B-009).
    version_source: Literal["inventory", "scanner"]
    locations: list[str]
    summary: str | None
    evidence: list[str]


class Secret(Model):
    """One committed secret: rule, place, HEAD or history only, vendor prefix; never the value (D8)."""

    id: str
    rule: str
    # gitleaks, or rules (rules/files.py).
    tool: str
    description: str
    file: str
    line: int | None
    commit: str | None
    date: str | None
    at_head: bool
    test_or_docs: bool
    prefix: str | None
    fingerprint: str | None
    entropy: float | None
    tags: list[str]
    evidence: list[str]


class Signal(Model):
    """One no-CVE supply-chain finding from a rule: where it is and what matched (never the full line)."""

    id: str
    rule: str
    title: str
    file: str
    # 0 when the rule has no line (a whole-lockfile finding).
    line: int
    detail: str
    target: Literal["ci", "container", "package"]
    pattern: Literal["attack_pattern", "hygiene"]
    # Rule base value 0..1 from the rules.toml that defines the rule.
    severity: float
    evidence: list[str]
    # Package signals only: the package and its dev flag (None: unknown or not a package).
    purl: str | None = None
    dev: bool | None = None


class PluginSignals(Model):
    """What a plugin's signals hook returns: signals plus the counts and notes s3 records."""

    signals: list[Signal] = []
    counts: dict[str, int] = {}
    notes: list[str] = []


class ArchiveRef(Model):
    """A package archive as the configured registry publishes it: URL and hashes (algorithm -> hex)."""

    name: str
    version: str
    url: str
    hashes: dict[str, str]


class DbVersions(Model):
    """raw/db_versions.json: the snapshot a run scanned with and a hash per database in it (D20, D44)."""

    snapshot: str
    grype: dict[str, str]
    osv: dict[str, str]


class ScanRun(Model):
    """One scanner run in s3: exit code, outcome and the evidence id of its raw output."""

    tool: str
    version: str
    exit_code: int | None
    status: StepStatus
    evidence: str | None = None
    note: str | None = None


class S3Result(Model):
    """steps/s3.json: merged vulnerabilities, secrets, each scanner run, the database snapshot, counts."""

    status: StepStatus
    vulns: list[Vuln] = []
    secrets: list[Secret] = []
    signals: list[Signal] = []
    scans: list[ScanRun] = []
    db: DbVersions | None = None
    counts: dict[str, int] = {}
    plugin_errors: list[PluginError] = []
    notes: list[str] = []


Grade = Literal["verified", "heuristic", "inferred", "unknown"]
Band = Literal["critical", "high", "medium", "low", "info"]
# R0 no app file imports it, R1 imported, R2 advisory function used, R3 called in a request handler (D59).
Reach = Literal["R0", "R1", "R2", "R3"]


class Reachability(Model):
    """One package's source-search level with the import sites behind it (file:line) and their evidence."""

    level: Reach
    sites: list[str] = []
    evidence: list[str] = []


class Factor(Model):
    """One score factor: weight, value 0..1, grade, what it rests on and the evidence it cites."""

    name: str
    weight: int
    value: float
    grade: Grade
    basis: str
    evidence: list[str] = []


class Priority(Model):
    """One finding's score: factors, overrides applied, band and the confidence shown (D59)."""

    finding: str
    kind: Literal["vuln", "secret", "signal"]
    score: float
    raw_score: float
    band: Band
    # Weight of factors not graded unknown (D59).
    confidence: int
    # False when the scanner chose the version (R3-5).
    confirmed: bool
    # None: KEV unavailable or the finding has no CVE.
    kev: bool | None
    overrides: list[str]
    factors: list[Factor]


class IntelSource(Model):
    """One intel feed in s4: status, cache day, catalog version or score dates, and its evidence id."""

    name: Literal["kev", "epss"]
    status: StepStatus
    day: str | None = None
    version: str | None = None
    evidence: str | None = None
    note: str | None = None


class S4Result(Model):
    """steps/s4.json: one priority per finding (highest first), the intel used, counts and notes."""

    status: StepStatus
    priorities: list[Priority] = []
    intel: list[IntelSource] = []
    counts: dict[str, int] = {}
    plugin_errors: list[PluginError] = []
    notes: list[str] = []


AgentStatus = Literal["ok", "not_run", "masked", "blocked", "invalid", "budget", "failed"]


class AgentUsage(Model):
    """Model requests, tool calls and reported tokens of one agent call."""

    turns: int = 0
    tool_calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0


class AgentResult(Model):
    """One agent call (DESIGN.md section 7): status, checked output or None, dropped claims, masked count."""

    agent: str
    finding: str
    status: AgentStatus
    provider: str | None
    model: str | None
    # Validated output with the claims that passed the evidence check; None unless ok or masked.
    data: dict[str, Any] | None = None
    dropped_claims: list[str] = []
    refused_tools: list[str] = []
    masked: int = 0
    usage: AgentUsage = AgentUsage()
    # "provider model" of every model that answered a request of this call, first use first.
    answered_by: list[str] = []
    # raw/agents/<finding>/<agent>.json, relative to raw/.
    record: str | None = None
    note: str | None = None


class Opinion(Model):
    """The AI opinion on one finding: triage, optional challenge and rebuttal, code-decided outcome."""

    finding: str
    score: float
    kev: bool | None
    triage: AgentResult
    challenge: AgentResult | None = None
    rebuttal: AgentResult | None = None
    outcome: Literal["no_opinion", "triaged", "agreed", "disputed"]
    label: str

    def calls(self) -> list[AgentResult]:
        """Return the agent calls in order: triage, challenge, rebuttal."""
        return [r for r in (self.triage, self.challenge, self.rebuttal) if r is not None]


class Inspection(Model):
    """The AI opinion on one rule-flagged package: inspection, optional challenge and rebuttal (D75)."""

    finding: str
    purl: str
    score: float
    version: str
    # The version read_diff compares against; None with base_note saying why.
    base_version: str | None = None
    base_note: str | None = None
    inspection: AgentResult
    challenge: AgentResult | None = None
    rebuttal: AgentResult | None = None
    outcome: Literal["no_opinion", "inspected", "agreed", "disputed"]
    label: str

    def calls(self) -> list[AgentResult]:
        """Return the agent calls in order: inspection, challenge, rebuttal."""
        return [r for r in (self.inspection, self.challenge, self.rebuttal) if r is not None]


class Review(Model):
    """The Upgrade Reviewer's opinion on one actionable plan; plan code never reads it (R8, D74)."""

    plan: str
    package: str
    to_version: str
    review: AgentResult
    label: str

    def calls(self) -> list[AgentResult]:
        """Return the one agent call."""
        return [self.review]


class S5Result(Model):
    """steps/s5.json: agent opinions (advice only, R8), the pinned provider and model, call counts."""

    status: StepStatus
    provider: str | None
    model: str | None
    worst_case: int
    opinions: list[Opinion] = []
    inspections: list[Inspection] = []
    reviews: list[Review] = []
    counts: dict[str, int] = {}
    notes: list[str] = []


class Edit(Model):
    """One file change a plan makes (core/edits.py): a JSON key path set, or one line replaced."""

    file: str
    kind: Literal["json_set", "replace_line"]
    # json_set: key path from the document root.
    path: list[str] = []
    # replace_line: 1-based line number.
    line: int | None = None
    # Value or line text the plan saw; json_set None: the key was absent. A differing file refuses the edit.
    old: str | None = None
    value: str


class Fix(Model):
    """What a plugin's plan_fix returns: edits, or the reason the plan stays manual."""

    edits: list[Edit] = []
    manual: str | None = None
    notes: list[str] = []


class Plan(Model):
    """One plan (Task 4): a package to one version through edits, or a manual plan with its reason."""

    id: str
    kind: Literal["actionable", "manual"]
    # None for a secret's plan.
    plugin: str | None = None
    package: str | None = None
    purl_type: str | None = None
    from_versions: list[str] = []
    to_version: str | None = None
    # The target's first version part differs from an installed version's.
    major: bool = False
    # Finding ids (V..., K...) the plan answers.
    targets: list[str]
    # Advisories the target version fixes, and those with no published fix.
    fixes: list[str] = []
    unfixed: list[str] = []
    edits: list[Edit] = []
    reason: str | None = None
    notes: list[str] = []
    # SHA-256 of the intent (s5_plans.plan_hash); A1 approves this value.
    plan_hash: str


class PlansResult(Model):
    """steps/plans.json: the plans s5 made from s3 (code only, R8), counts and notes."""

    status: StepStatus
    plans: list[Plan] = []
    counts: dict[str, int] = {}
    plugin_errors: list[PluginError] = []
    notes: list[str] = []


Decision = Literal["approve", "reject", "defer", "acknowledge"]


class Approval(Model):
    """One gate decision (A1 per plan, A2 per set): who decided what, on which hash, when."""

    gate: Literal["A1", "A2"]
    # Plan id (A1) or set id (A2).
    target: str
    hash: str
    decision: Decision
    by: str
    at: datetime


class Approvals(Model):
    """approvals.json: every gate decision in order; the latest per gate and target stands."""

    decisions: list[Approval] = []


class Relock(Model):
    """A plugin's refresh_lock result: status, the exact command flags, lockfiles rewritten, findings."""

    status: Literal["ok", "failed", "not_run"]
    flags: list[str] = []
    files: list[str] = []
    # Repo registry config moved aside (Task 4, registry trust); never a token value.
    findings: list[str] = []
    note: str | None = None
    log: str | None = None


class SetPlan(Model):
    """One plan in a set, by id and the plan_hash A1 approved."""

    id: str
    plan_hash: str


class PlanSet(Model):
    """raw/sets/<id>/set.json (A2): approved plans, stored files, combined patch, relock record, set_hash."""

    id: str
    plans: list[SetPlan]
    status: Literal["prepared", "lockfile_not_prepared", "relock_failed", "edit_failed"]
    # Path relative to the project -> SHA-256 of raw/sets/<id>/files/<path>.
    files: dict[str, str] = {}
    patch: str
    patch_sha256: str
    relock: list[Relock] = []
    set_hash: str
    notes: list[str] = []
    created: datetime


Verdict = Literal["VERIFIED", "PARTIAL", "FAILED"]


class S6Check(Model):
    """One s6 check (set_hash, apply, install, build, test, rescan): its state, detail and log."""

    name: str
    status: Literal["pass", "warn", "fail", "not_run"]
    detail: str
    # raw/sandbox/<set>-<n>-<plugin><i>-<check>.log, relative to the run; None when nothing ran.
    log: str | None = None


class S6Result(Model):
    """steps/s6.json: the set validated, each check, the code verdict and the before and after comparison."""

    status: StepStatus
    set: str | None = None
    set_hash: str | None = None
    checks: list[S6Check] = []
    # None when s6 did not run (no approved set, refused).
    verdict: Verdict | None = None
    snapshot: str | None = None
    # Finding ids (V...) from s3: fixed only when a tool that reported it ran after (D21).
    fixed: list[str] = []
    remaining: list[str] = []
    unconfirmed: list[str] = []
    # "purl advisory" reported after but not before.
    new: list[str] = []
    # After FAILED: each plan alone with its own lockfile (never shipped), plan id to verdict (Task 5).
    retries: dict[str, Verdict] = {}
    notes: list[str] = []


class EvidenceRef(Model):
    """One evidence record a finding cites, as evidence.jsonl holds it; kind None when it is missing."""

    id: str
    kind: str | None
    ref: str | None
    data: dict[str, Any] = {}


class Finding(Model):
    """One finding in the report: the s3 finding, its s4 priority (None: not scored) and dependency path."""

    vuln: Vuln
    priority: Priority | None
    # purls from a root component to this one; [] when no path is known.
    path: list[str]


class SecretFinding(Model):
    """One secret in the report: the s3 secret and its s4 priority (None: not scored)."""

    secret: Secret
    priority: Priority | None


class SignalFinding(Model):
    """One signal in the report: the s3 signal and its s4 priority (None: not scored)."""

    signal: Signal
    priority: Priority | None


class StepLine(Model):
    """One pipeline step's status in the report, with its notes."""

    step: str
    status: StepStatus
    notes: list[str] = []


class Report(Model):
    """report.json: the facts report.html is rendered from, copied from the run's step files."""

    run: str
    target: str
    commit: str | None
    created: datetime | None
    tools: dict[str, str]
    steps: list[StepLine]
    counts: dict[str, dict[str, int]]
    intel: list[IntelSource]
    db: DbVersions | None
    findings: list[Finding]
    secrets: list[SecretFinding] = []
    signals: list[SignalFinding] = []
    # AI opinions from s5, shown beside the facts, never used by a score (R8, R14).
    opinions: list[Opinion] = []
    inspections: list[Inspection] = []
    reviews: list[Review] = []
    evidence: dict[str, EvidenceRef]
    audit_checked: bool
    # First broken line of audit.jsonl; None when intact or not checked.
    audit_broken: int | None


class S8Result(Model):
    """steps/s8.json: the report files written and notes."""

    status: StepStatus
    files: list[str] = []
    notes: list[str] = []

"""Data shapes shared across steps (pydantic); step files are validated against these at write and read."""

from datetime import datetime
from typing import Literal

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
    """steps/s3.json: merged vulnerabilities, each scanner run, the database snapshot used, and counts."""

    status: StepStatus
    vulns: list[Vuln] = []
    scans: list[ScanRun] = []
    db: DbVersions | None = None
    counts: dict[str, int] = {}
    notes: list[str] = []

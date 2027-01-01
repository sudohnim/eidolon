"""The sections of a report."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ReportHeader(BaseModel):
    #: the data is not real
    title: str = "Your Privacy Report"
    generated: str = ""
    target: str = ""
    #: 5 of 12 leaks closed
    progress: str = ""
    #: the searches that failed
    no_answer: str = ""


class KnownGroup(BaseModel):
    title: str
    items: list[str] = []


class DossierRecord(BaseModel):
    """One leaked record, without its password and its hash."""

    username: str = ""
    #: what it says about the password, or about its hash
    password: str = ""
    address: str = ""
    phone: str = ""

    def display(self) -> str:
        parts: list[str] = []
        if self.username:
            parts.append(f"username: {self.username}")
        if self.password:
            parts.append(self.password)
        if self.address:
            parts.append(f"address: {self.address}")
        if self.phone:
            parts.append(f"phone: {self.phone}")
        return "  ·  ".join(parts)


class DossierGroup(BaseModel):
    source: str = ""
    records: list[DossierRecord] = Field(default_factory=list)


class Dossier(BaseModel):
    intro: str = ""
    groups: list[DossierGroup] = []


class WebProperty(BaseModel):
    target: str = ""
    capture_count: int = 0
    sample_url: str = ""


class TrainingPile(BaseModel):
    intro: str = ""
    headline: str = ""
    index_id: str = ""
    properties: list[WebProperty] = Field(default_factory=list)


class Changes(BaseModel):
    """What changed since the previous scan."""

    intro: str = ""
    new_findings: list[str] = Field(default_factory=list)
    resolved_findings: list[str] = Field(default_factory=list)


class LockedRow(BaseModel):
    label: str = ""
    summary: str = ""


class LockedSources(BaseModel):
    """Sources that need a subscription or a key the scan did not have."""

    title: str = "Not Searched: These Need Your Own Account"
    intro: str = ""
    rows: list[LockedRow] = Field(default_factory=list)


class ReportModel(BaseModel):
    header: ReportHeader = Field(default_factory=ReportHeader)
    locked: LockedSources | None = None
    #: searches that gave no answer, in plain words
    unanswered: list[str] = Field(default_factory=list)
    #: the hosts that got an identifier of the person, for each source
    receivers: list[str] = Field(default_factory=list)
    #: how to get a better result from the next scan
    next_scan: list[KnownGroup] = Field(default_factory=list)
    summary: str = ""
    known_groups: list[KnownGroup] = Field(default_factory=list)
    #: the list of the leaks, one group for each status
    closing: list[KnownGroup] = Field(default_factory=list)
    dossier: Dossier | None = None
    top_risks: list[str] = Field(default_factory=list)
    training_pile: TrainingPile | None = None
    changes: Changes | None = None

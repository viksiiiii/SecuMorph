from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    file_path: Path
    line: int
    column: int
    message: str
    evidence: str
    recommendation: str
    related_lines: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["file_path"] = str(self.file_path)
        return data


@dataclass(frozen=True)
class SourceFile:
    path: Path
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

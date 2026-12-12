from __future__ import annotations

from abc import ABC, abstractmethod

from analyzer.models import SecurityFinding, SourceFile


class Rule(ABC):
    @abstractmethod
    def check(self, source: SourceFile) -> list[SecurityFinding]:
        raise NotImplementedError

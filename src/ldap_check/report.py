"""Collect findings and print them as they arrive."""

import sys
from dataclasses import dataclass, field
from enum import Enum


class Status(Enum):
    OK = "OK"
    INFO = "INFO"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIP = "SKIP"


_COLORS = {
    Status.OK: "\033[32m",
    Status.INFO: "\033[36m",
    Status.WARN: "\033[33m",
    Status.FAIL: "\033[31m",
    Status.SKIP: "\033[90m",
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"


@dataclass
class Finding:
    section: str
    status: Status
    message: str
    hint: str | None = None
    details: list[str] = field(default_factory=list)


class Reporter:
    def __init__(self, color: bool | None = None, stream=None) -> None:
        self.stream = stream or sys.stdout
        self.color = self.stream.isatty() if color is None else color
        self.findings: list[Finding] = []
        self._section = ""

    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if self.color else text

    def header(self, text: str) -> None:
        print(self._c(_BOLD, text), file=self.stream)

    def section(self, title: str) -> None:
        self._section = title
        print(file=self.stream)
        print(self._c(_BOLD, f"[{title}]"), file=self.stream)

    def add(
        self,
        status: Status,
        message: str,
        hint: str | None = None,
        details: list[str] | None = None,
    ) -> Finding:
        finding = Finding(self._section, status, message, hint, details or [])
        self.findings.append(finding)
        label = self._c(_COLORS[status], f"{status.value:<4}")
        print(f"  {label}  {message}", file=self.stream)
        for line in finding.details:
            print(f"        {self._c(_DIM, line)}", file=self.stream)
        if hint:
            for i, line in enumerate(hint.splitlines()):
                prefix = "→ " if i == 0 else "  "
                print(f"        {prefix}{line}", file=self.stream)
        return finding

    def count(self, status: Status) -> int:
        return sum(1 for f in self.findings if f.status is status)

    def summary(self) -> int:
        """Print the summary and return the process exit code."""
        fails = self.count(Status.FAIL)
        warns = self.count(Status.WARN)
        print(file=self.stream)
        if fails:
            text = self._c(_COLORS[Status.FAIL], f"Ergebnis: {fails} Fehler, {warns} Warnungen")
        elif warns:
            text = self._c(_COLORS[Status.WARN], f"Ergebnis: erreichbar, {warns} Warnungen")
        else:
            text = self._c(_COLORS[Status.OK], "Ergebnis: alles in Ordnung")
        print(self._c(_BOLD, text), file=self.stream)
        return 1 if fails else 0

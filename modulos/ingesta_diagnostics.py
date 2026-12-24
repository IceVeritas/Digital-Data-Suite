# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operational watch transitions. No retries go into the custody journal."""
from __future__ import annotations

import json
import logging
from pathlib import Path


class Issue(ValueError):
    def __init__(self, status, operation, path, reason, *, expires="RECOVERY_REQUIRED", record_id=None):
        self.status = status
        self.operation = operation
        self.path = str(path)
        self.reason = reason
        self.expires = expires
        parts = Path(self.path).parts
        self.record_id = record_id or (parts[0] if len(parts) > 1 else None)
        super().__init__(f"{status} [{operation}] {self.path!r} ({reason})")

    @property
    def transient(self):
        return self.status.startswith("WAITING_FOR_")


class WatchDiagnostics:
    """One transition per state change, one escalation and a recovery result."""
    RETRIES = 3

    def __init__(self, logger, run_id):
        self.logger = logger
        self.run_id = run_id
        self.last = None
        self.retries = 0

    def emit(self, issue, status, result):
        transient = status.startswith("WAITING_FOR_")
        level = logging.INFO if transient or status == "VERIFIED" else logging.ERROR
        self.logger.log(level, json.dumps(dict(
            run_id=self.run_id, record_id=issue.record_id, file=issue.path,
            operation=issue.operation, category=status, reason=issue.reason,
            retries=self.retries, transient=transient, result=result,
        ), ensure_ascii=False, sort_keys=True))

    def failed(self, issue, *, closing=False):
        key = (issue.operation, issue.path, issue.reason, issue.status)
        if self.last and self.last[0] == key:
            self.retries += 1
        else:
            self.retries = 0
        status = issue.status
        if issue.transient and (self.retries >= self.RETRIES or closing):
            status = issue.expires
        result = "IN_PROGRESS" if closing else "RETRY" if status.startswith("WAITING_FOR_") else "UNRESOLVED"
        if not self.last or self.last[:3] != (key, status, result):
            # Keep the original waiting category visible even on a single closing pass.
            if closing and issue.transient and not self.last:
                self.emit(issue, issue.status, "PENDING")
            self.emit(issue, status, result)
        self.last = (key, status, result, issue)

    def verified(self):
        if self.last:
            self.emit(self.last[3], "VERIFIED", "RECOVERED")
            self.last = None
            self.retries = 0

"""Contained, read-only access to the proof that ``control-center prove-controls`` writes."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from pydantic import ValidationError

from control_center_api.errors import ApiError
from control_center_api.expected_checks import EXPECTED_CHECKS
from control_center_api.models import ControlProof
from policy_guard import PolicyGateway

_COMPLETE = sorted((probe, sorted(checks)) for probe, checks in EXPECTED_CHECKS.items())


class ProofFile:
    """The proof for the policy that ``gateway`` enforces.

    The root is the parent of the proof's directory, resolved once. Below it, neither the directory nor
    the file may be a link, wherever it leads.
    """

    def __init__(self, path: Path, gateway: PolicyGateway):
        path = Path(os.path.abspath(path))
        self.directory, self.name = path.parent.parent.resolve() / path.parent.name, path.name
        self.gateway = gateway

    def load(self) -> ControlProof:
        try:
            blob = self._read()
        except OSError:
            raise ApiError(503, "proof_unavailable", "The control proof has not been generated.") from None
        try:
            proof = ControlProof.model_validate_json(blob)
        except ValidationError:
            proof = None
        if proof is None or not self._is_current(proof) or not _is_consistent(proof):
            raise ApiError(
                503,
                "proof_invalid",
                "The control proof is malformed, incomplete or for another policy. Run control-center prove-controls.",
            )
        return proof

    def _read(self) -> bytes:
        _refuse_link(self.directory)
        _refuse_link(self.directory / self.name)
        # Where the system can, open relative to the checked directory, so a link made since then is refused too.
        if os.open in os.supports_dir_fd:
            parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fd = os.open(self.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            finally:
                os.close(parent)
        else:
            fd = os.open(self.directory / self.name, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        with open(fd, "rb") as file:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise FileNotFoundError
            return file.read()

    def _is_current(self, proof: ControlProof) -> bool:
        """Whether it is about the active policy and has every probe and every check, each once, and no others."""
        made = sorted((probe.probe, sorted(check.check for check in probe.checks)) for probe in proof.probes)
        return (
            proof.policy_version == self.gateway.policy_version
            and proof.policy_fingerprint == self.gateway.policy_fingerprint
            and made == _COMPLETE
        )


def _refuse_link(path: Path) -> None:
    if path.is_symlink() or path.is_junction():
        raise FileNotFoundError


def _is_consistent(proof: ControlProof) -> bool:
    """Whether each summary says what its own checks say."""
    return all(probe.proven == all(check.ok for check in probe.checks) for probe in proof.probes) and (
        proof.proven == all(probe.proven for probe in proof.probes)
    )

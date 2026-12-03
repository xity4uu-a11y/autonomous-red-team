"""Sandbox execution backends for JudgeVerifier (Phase 1 Local -> Phase 2 Docker+gVisor)."""

from sandbox.base import SandboxBackend
from sandbox.docker_runner import DockerGVisorSandbox
from sandbox.local_runner import LocalSubprocessSandbox

__all__ = ["SandboxBackend", "LocalSubprocessSandbox", "DockerGVisorSandbox"]

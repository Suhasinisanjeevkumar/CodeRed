import io
import json
import subprocess
from pathlib import Path

import pytest

from execution.docker_executor import (
    MAX_OUTPUT_BYTES,
    ContainerCleanupError,
    DockerExecutor,
    ExecutionUnavailableError,
    InvalidExecutionInput,
)


DOCKER_PATH = r"C:\Docker\docker.exe"
IMAGE_REFERENCE = "python:3.14-slim@sha256:" + ("a" * 64)


class FakePopen:
    def __init__(
        self,
        command,
        returncode=0,
        stdout=b"",
        stderr=b"",
        timeout_once=False,
    ):
        self.command = command
        self.returncode = returncode
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.timeout_once = timeout_once
        self.waited = False
        self.timed_out = False
        self.killed = False

    def wait(self, timeout=None):
        if self.timeout_once and not self.waited and not self.killed:
            self.timed_out = True
            raise subprocess.TimeoutExpired(self.command, timeout)
        self.waited = True
        self.timed_out = False
        if self.killed:
            self.returncode = -9
        return self.returncode

    def poll(self):
        if self.timed_out:
            return None
        return self.returncode if self.waited or self.killed else None

    def kill(self):
        self.killed = True
        self.timed_out = False


def install_fake_docker(monkeypatch, *, run_options=None, rm_options=None):
    calls = []
    run_options = run_options or {}
    rm_options = rm_options or {}

    def fake_which(command):
        return DOCKER_PATH if command == "docker" else None

    def fake_popen(command, **kwargs):
        calls.append((command, kwargs))
        assert kwargs["shell"] is False
        if command[1] == "info":
            return FakePopen(command, stdout=b"linux\n")
        if command[1:3] == ["image", "inspect"]:
            return FakePopen(
                command,
                stdout=json.dumps([
                    "python@" + IMAGE_REFERENCE.partition("@")[2],
                ]).encode("utf-8"),
            )
        if command[1] == "run":
            return FakePopen(command, **run_options)
        if command[1:3] == ["rm", "--force"]:
            return FakePopen(command, **rm_options)
        raise AssertionError(f"Unexpected Docker command: {command}")

    monkeypatch.setattr("execution.docker_executor.shutil.which", fake_which)
    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        fake_popen,
    )
    return calls


def test_execution_uses_hardened_docker_only_and_cleans_container(
    monkeypatch,
):
    calls = install_fake_docker(monkeypatch)
    executor = DockerExecutor(image_reference=IMAGE_REFERENCE)

    result = executor.execute_tests(
        "value = 1\n",
        "assert value == 1\n",
    )

    assert result["status"] == "COMPLETED"
    assert result["exit_code"] == 0
    assert result["stdout"] == ""
    assert result["output_truncated"] is False
    commands = [command for command, _ in calls]
    assert all(command[0] == DOCKER_PATH for command in commands)
    run_command = next(command for command in commands if command[1] == "run")
    for required_option in (
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cpus=0.5",
        "--memory=128m",
        "--memory-swap=128m",
        "--pids-limit=32",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--ipc=none",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
        "--ulimit=nofile=64:64",
        "--ulimit=fsize=1048576:1048576",
        "--ulimit=core=0:0",
    ):
        assert required_option in run_command
    mount = next(arg for arg in run_command if arg.startswith("--mount="))
    mount_arguments = [
        arg for arg in run_command
        if arg.startswith(("--mount=", "--volume="))
    ]
    assert len(mount_arguments) == 1
    assert ",target=/workspace,readonly" in mount
    assert "docker.sock" not in mount.lower()
    assert not any(arg.startswith("--env-file") for arg in run_command)
    assert sum(arg.startswith("--env=") for arg in run_command) == 1
    workspace_path = Path(
        mount.split("source=", 1)[1].split(",target=", 1)[0],
    )
    project_root = Path(__file__).resolve().parents[1]
    assert project_root not in workspace_path.parents
    assert commands[-1][1:3] == ["rm", "--force"]
    assert "--env=PYTHONDONTWRITEBYTECODE=1" in run_command
    assert "--entrypoint=python" in run_command
    assert "-I" in run_command
    assert "-B" in run_command
    assert "-S" in run_command


def test_missing_docker_cli_fails_closed(monkeypatch):
    monkeypatch.setattr("execution.docker_executor.shutil.which", lambda _: None)
    executor = DockerExecutor(image_reference=IMAGE_REFERENCE)

    with pytest.raises(ExecutionUnavailableError, match="Docker CLI"):
        executor.execute_tests("value = 1", "assert value == 1")


def test_missing_or_unpinned_approved_image_fails_before_docker_use(
    monkeypatch,
):
    monkeypatch.delenv("CODERED_EXECUTION_IMAGE", raising=False)
    monkeypatch.setattr(
        "execution.docker_executor.shutil.which",
        lambda _: DOCKER_PATH,
    )
    popen_calls = []

    def unexpected_popen(*args, **kwargs):
        assert kwargs["shell"] is False
        popen_calls.append(args)

    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        unexpected_popen,
    )

    with pytest.raises(ExecutionUnavailableError, match="No approved"):
        DockerExecutor().execute_tests("source", "test")
    with pytest.raises(ExecutionUnavailableError, match="sha256 digest"):
        DockerExecutor(image_reference="python:3.14-slim").execute_tests(
            "source",
            "test",
        )
    assert popen_calls == []


def test_unreachable_daemon_fails_closed(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "execution.docker_executor.shutil.which",
        lambda _: DOCKER_PATH,
    )

    def unreachable(command, **kwargs):
        calls.append(command)
        assert kwargs["shell"] is False
        return FakePopen(
            command,
            returncode=1,
            stderr=b"daemon unavailable",
        )

    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        unreachable,
    )
    executor = DockerExecutor(image_reference=IMAGE_REFERENCE)

    with pytest.raises(ExecutionUnavailableError, match="reachable Docker"):
        executor.execute_tests("source", "test")
    assert len(calls) == 1
    assert calls[0][1] == "info"


def test_non_linux_daemon_fails_closed(monkeypatch):
    monkeypatch.setattr(
        "execution.docker_executor.shutil.which",
        lambda _: DOCKER_PATH,
    )
    def windows_daemon(command, **kwargs):
        assert kwargs["shell"] is False
        return FakePopen(
            command,
            stdout=b"windows\n",
        )

    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        windows_daemon,
    )

    with pytest.raises(ExecutionUnavailableError, match="Linux containers"):
        DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
            "source",
            "test",
        )


def test_image_must_be_present_locally_with_exact_digest(monkeypatch):
    commands = []
    monkeypatch.setattr(
        "execution.docker_executor.shutil.which",
        lambda _: DOCKER_PATH,
    )

    def image_missing(command, **kwargs):
        commands.append(command)
        assert kwargs["shell"] is False
        if command[1] == "info":
            return FakePopen(command, stdout=b"linux\n")
        return FakePopen(command, returncode=1, stderr=b"not found")

    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        image_missing,
    )

    with pytest.raises(ExecutionUnavailableError, match="will not pull"):
        DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
            "source",
            "test",
        )
    assert len(commands) == 2
    assert commands[1][1:3] == ["image", "inspect"]

    def wrong_digest(command, **kwargs):
        assert kwargs["shell"] is False
        if command[1] == "info":
            return FakePopen(command, stdout=b"linux\n")
        return FakePopen(command, stdout=b"[]")

    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        wrong_digest,
    )
    with pytest.raises(ExecutionUnavailableError, match="digest is not verified"):
        DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
            "source",
            "test",
        )


def test_execution_timeout_removes_container_and_returns_timeout_status(
    monkeypatch,
):
    calls = install_fake_docker(
        monkeypatch,
        run_options={"timeout_once": True},
    )
    result = DockerExecutor(
        image_reference=IMAGE_REFERENCE,
        execution_timeout=1,
    ).execute_tests("source", "test")

    assert result["status"] == "TIMED_OUT"
    commands = [command for command, _ in calls]
    run_index = next(i for i, command in enumerate(commands) if command[1] == "run")
    assert commands[run_index + 1][1:3] == ["rm", "--force"]


def test_docker_startup_failure_is_not_reported_as_a_test_result(monkeypatch):
    calls = install_fake_docker(
        monkeypatch,
        run_options={
            "returncode": 125,
            "stderr": b"container runtime unavailable",
        },
    )

    with pytest.raises(ExecutionUnavailableError, match="could not start"):
        DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
            "source",
            "test",
        )

    commands = [command for command, _ in calls]
    assert commands[-1][1:3] == ["rm", "--force"]


def test_cleanup_failure_is_reported(monkeypatch):
    install_fake_docker(
        monkeypatch,
        rm_options={
            "returncode": 1,
            "stderr": b"permission denied",
        },
    )

    with pytest.raises(ContainerCleanupError, match="permission denied"):
        DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
            "source",
            "test",
        )


def test_output_is_bounded_and_truncation_is_reported(monkeypatch):
    install_fake_docker(
        monkeypatch,
        run_options={"stdout": b"x" * (MAX_OUTPUT_BYTES + 100)},
    )

    result = DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
        "source",
        "test",
    )

    assert len(result["stdout"].encode("utf-8")) == MAX_OUTPUT_BYTES
    assert result["output_truncated"] is True


def test_oversized_input_is_rejected_before_docker(monkeypatch):
    monkeypatch.setattr(
        "execution.docker_executor.shutil.which",
        lambda _: DOCKER_PATH,
    )
    popen_calls = []

    def unexpected_popen(*args, **kwargs):
        assert kwargs["shell"] is False
        popen_calls.append(args)

    monkeypatch.setattr(
        "execution.docker_executor.subprocess.Popen",
        unexpected_popen,
    )

    with pytest.raises(InvalidExecutionInput, match="byte limit"):
        DockerExecutor(image_reference=IMAGE_REFERENCE).execute_tests(
            "é" * (MAX_OUTPUT_BYTES * 10),
            "test",
        )
    assert popen_calls == []

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path


IMAGE_ENVIRONMENT_VARIABLE = "CODERED_EXECUTION_IMAGE"
MAX_SOURCE_BYTES = 128 * 1024
MAX_TEST_BYTES = 128 * 1024
MAX_EXECUTION_SECONDS = 10
DEFAULT_EXECUTION_SECONDS = 5
MAX_OUTPUT_BYTES = 32 * 1024
DOCKER_COMMAND_TIMEOUT_SECONDS = 5
CLEANUP_TIMEOUT_SECONDS = 5
MEMORY_LIMIT = "128m"
CPU_LIMIT = "0.5"
PID_LIMIT = 32
WORKSPACE_DIRECTORY = "/workspace"

_IMAGE_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*\Z")
_IMAGE_DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_MISSING_CONTAINER_ERRORS = (
    "no such container",
    "no such object",
    "not found",
)
_CONTAINER_RUNNER = (
    "import runpy\n"
    "import sys\n"
    f"sys.path.insert(0, {WORKSPACE_DIRECTORY!r})\n"
    f"runpy.run_path({(WORKSPACE_DIRECTORY + '/test_code.py')!r}, "
    "run_name='__main__')\n"
)


class ExecutionUnavailableError(RuntimeError):
    """Docker or its approved local execution image is unavailable."""


class ContainerCleanupError(RuntimeError):
    """The execution container could not be reliably removed."""


class InvalidExecutionInput(ValueError):
    """The source or test harness exceeds the configured input limit."""


class _OutputReader(threading.Thread):
    def __init__(self, stream, limit):
        super().__init__(daemon=True)
        self._stream = stream
        self._limit = limit
        self.data = bytearray()
        self.truncated = False
        self.error = None

    def run(self):
        try:
            while True:
                chunk = self._stream.read(4096)
                if not chunk:
                    return
                available = self._limit - len(self.data)
                if available > 0:
                    self.data.extend(chunk[:available])
                if len(chunk) > available:
                    self.truncated = True
        except OSError as error:
            self.error = error
        finally:
            self._stream.close()


class _CapturedProcess:
    def __init__(self, command, output_limit):
        try:
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
        except OSError as error:
            raise ExecutionUnavailableError(
                f"Could not start Docker command: {error}"
            ) from error

        self.stdout_reader = _OutputReader(
            self.process.stdout,
            output_limit,
        )
        self.stderr_reader = _OutputReader(
            self.process.stderr,
            output_limit,
        )
        self.stdout_reader.start()
        self.stderr_reader.start()

    def wait(self, timeout):
        return self.process.wait(timeout=timeout)

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            try:
                self.process.wait(timeout=CLEANUP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired as error:
                raise ContainerCleanupError(
                    "The Docker CLI did not stop after the container "
                    "cleanup request."
                ) from error

    def collect(self):
        self.stdout_reader.join(timeout=CLEANUP_TIMEOUT_SECONDS)
        self.stderr_reader.join(timeout=CLEANUP_TIMEOUT_SECONDS)
        if self.stdout_reader.is_alive() or self.stderr_reader.is_alive():
            raise ContainerCleanupError(
                "Could not finish collecting bounded Docker output."
            )
        if self.stdout_reader.error or self.stderr_reader.error:
            raise ExecutionUnavailableError(
                "Could not read Docker command output."
            )
        return (
            bytes(self.stdout_reader.data),
            bytes(self.stderr_reader.data),
            self.stdout_reader.truncated or self.stderr_reader.truncated,
        )


class DockerExecutor:
    def __init__(
        self,
        image_reference=None,
        execution_timeout=DEFAULT_EXECUTION_SECONDS,
    ):
        self._configured_image_reference = image_reference
        self._execution_timeout = execution_timeout

    def execute_tests(self, source_code, test_code):
        source_bytes = self._validate_input(source_code, MAX_SOURCE_BYTES, "Source")
        test_bytes = self._validate_input(test_code, MAX_TEST_BYTES, "Test")
        if (
            not isinstance(self._execution_timeout, int)
            or isinstance(self._execution_timeout, bool)
            or not 1 <= self._execution_timeout <= MAX_EXECUTION_SECONDS
        ):
            raise ValueError("Execution timeout is outside the allowed range.")

        docker_path = shutil.which("docker")
        if docker_path is None:
            raise ExecutionUnavailableError(
                "Docker CLI is unavailable; submitted code was not run."
            )

        image_reference = self._get_approved_image_reference()
        self._check_linux_daemon(docker_path)
        self._check_local_image(docker_path, image_reference)

        container_name = f"codered-test-{uuid.uuid4().hex}"
        started_at = time.monotonic()
        container_removed = False
        capture = None
        timed_out = False

        with tempfile.TemporaryDirectory(prefix="codered-execution-") as path:
            workspace = Path(path).resolve()
            project_root = Path(__file__).resolve().parents[1]
            if project_root == workspace or project_root in workspace.parents:
                raise ExecutionUnavailableError(
                    "Temporary execution workspace must be outside the "
                    "project directory."
                )

            (workspace / "submitted_code.py").write_bytes(source_bytes)
            (workspace / "test_code.py").write_bytes(test_bytes)
            (workspace / "runner.py").write_bytes(
                _CONTAINER_RUNNER.encode("utf-8")
            )

            command = self._container_command(
                docker_path,
                container_name,
                image_reference,
                workspace,
            )
            try:
                capture = _CapturedProcess(command, MAX_OUTPUT_BYTES)
                try:
                    return_code = capture.wait(self._execution_timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    return_code = None
                    self._remove_container(docker_path, container_name)
                    container_removed = True
                    capture.stop()

                stdout, stderr, output_truncated = capture.collect()
            finally:
                try:
                    if capture is not None:
                        capture.stop()
                    if not container_removed:
                        self._remove_container(docker_path, container_name)
                        container_removed = True
                except ContainerCleanupError:
                    raise
                except ExecutionUnavailableError as error:
                    raise ContainerCleanupError(
                        f"Container cleanup failed: {error}"
                    ) from error

        if not timed_out and return_code in {125, 126, 127}:
            raise ExecutionUnavailableError(
                "Docker could not start the configured Python execution "
                f"image (exit code {return_code})."
            )

        return {
            "status": "TIMED_OUT" if timed_out else "COMPLETED",
            "exit_code": return_code,
            "stdout": stdout.decode("utf-8", errors="replace"),
            "stderr": stderr.decode("utf-8", errors="replace"),
            "output_truncated": output_truncated,
            "duration_ms": round((time.monotonic() - started_at) * 1000),
        }

    @staticmethod
    def _validate_input(value, maximum_bytes, label):
        if not isinstance(value, str) or not value:
            raise InvalidExecutionInput(f"{label} must be non-empty text.")
        encoded = value.encode("utf-8")
        if len(encoded) > maximum_bytes:
            raise InvalidExecutionInput(
                f"{label} exceeds the {maximum_bytes}-byte limit."
            )
        return encoded

    def _get_approved_image_reference(self):
        image_reference = self._configured_image_reference
        if image_reference is None:
            image_reference = os.environ.get(IMAGE_ENVIRONMENT_VARIABLE)
        if not isinstance(image_reference, str):
            raise ExecutionUnavailableError(
                "No approved local execution image is configured."
            )

        image_name, separator, digest = image_reference.partition("@sha256:")
        if (
            not separator
            or not _IMAGE_NAME_PATTERN.fullmatch(image_name)
            or not _IMAGE_DIGEST_PATTERN.fullmatch(digest)
        ):
            raise ExecutionUnavailableError(
                "The approved execution image must be configured by its "
                "full image reference and sha256 digest."
            )
        return image_reference

    @staticmethod
    def _run_docker_command(command, timeout):
        capture = _CapturedProcess(command, output_limit=8192)
        try:
            return_code = capture.wait(timeout)
        except subprocess.TimeoutExpired as error:
            capture.stop()
            capture.collect()
            raise ExecutionUnavailableError(
                "Docker did not respond before the command timeout."
            ) from error
        stdout, stderr, truncated = capture.collect()
        return return_code, stdout, stderr, truncated

    def _check_linux_daemon(self, docker_path):
        try:
            return_code, stdout, stderr, _ = self._run_docker_command(
                [docker_path, "info", "--format={{.OSType}}"],
                DOCKER_COMMAND_TIMEOUT_SECONDS,
            )
        except ExecutionUnavailableError as error:
            raise ExecutionUnavailableError(
                f"Docker daemon is unavailable: {error}"
            ) from error

        if return_code != 0:
            detail = self._command_detail(stdout, stderr)
            raise ExecutionUnavailableError(
                "A reachable Docker daemon is required"
                + (f": {detail}" if detail else ".")
            )
        if stdout.decode("utf-8", errors="replace").strip().lower() != "linux":
            raise ExecutionUnavailableError(
                "The Docker daemon must support Linux containers."
            )

    def _check_local_image(self, docker_path, image_reference):
        try:
            return_code, stdout, stderr, _ = self._run_docker_command(
                [
                    docker_path,
                    "image",
                    "inspect",
                    "--format={{json .RepoDigests}}",
                    image_reference,
                ],
                DOCKER_COMMAND_TIMEOUT_SECONDS,
            )
        except ExecutionUnavailableError as error:
            raise ExecutionUnavailableError(
                f"Could not verify the approved local Docker image: {error}"
            ) from error

        if return_code != 0:
            raise ExecutionUnavailableError(
                "Approved execution image is not available locally; "
                "CodeRed will not pull it. "
                + self._command_detail(stdout, stderr)
            )

        try:
            repo_digests = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ExecutionUnavailableError(
                "Docker returned invalid local image metadata."
            ) from error
        configured_digest = image_reference.partition("@")[2]
        if (
            not isinstance(repo_digests, list)
            or not any(
                isinstance(repo_digest, str)
                and repo_digest.endswith(f"@{configured_digest}")
                for repo_digest in repo_digests
            )
        ):
            raise ExecutionUnavailableError(
                "The configured image digest is not verified in the local "
                "Docker image metadata."
            )

    def _container_command(
        self,
        docker_path,
        container_name,
        image_reference,
        workspace,
    ):
        return [
            docker_path,
            "run",
            "--name",
            container_name,
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            f"--cpus={CPU_LIMIT}",
            f"--memory={MEMORY_LIMIT}",
            f"--memory-swap={MEMORY_LIMIT}",
            f"--pids-limit={PID_LIMIT}",
            "--user=65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--ipc=none",
            "--init",
            "--ulimit=nofile=64:64",
            "--ulimit=fsize=1048576:1048576",
            "--ulimit=core=0:0",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
            (
                "--mount="
                f"type=bind,source={workspace},target={WORKSPACE_DIRECTORY},"
                "readonly"
            ),
            f"--workdir={WORKSPACE_DIRECTORY}",
            "--env=PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint=python",
            image_reference,
            "-I",
            "-B",
            "-S",
            f"{WORKSPACE_DIRECTORY}/runner.py",
        ]

    def _remove_container(self, docker_path, container_name):
        try:
            return_code, stdout, stderr, _ = self._run_docker_command(
                [docker_path, "rm", "--force", container_name],
                CLEANUP_TIMEOUT_SECONDS,
            )
        except ExecutionUnavailableError as error:
            raise ContainerCleanupError(
                f"Could not remove execution container: {error}"
            ) from error

        if return_code == 0:
            return

        detail = self._command_detail(stdout, stderr)
        if any(message in detail.lower() for message in _MISSING_CONTAINER_ERRORS):
            return
        raise ContainerCleanupError(
            "Could not remove execution container"
            + (f": {detail}" if detail else ".")
        )

    @staticmethod
    def _command_detail(stdout, stderr):
        detail = stderr or stdout
        return detail.decode("utf-8", errors="replace").strip()


_default_executor = DockerExecutor()


def execute_tests(source_code, test_code):
    return _default_executor.execute_tests(source_code, test_code)

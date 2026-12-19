# CodeRed

CodeRed is an independent AI code verification and stress-testing platform.
It helps developers review Python source by combining deterministic static
analysis, AST verification, remediation and patch suggestions, targeted
security-test scenarios, Docker-based test execution, and optional local
GenAI review.

The problem it addresses is that static analysis alone can miss logical
defects and application-specific edge cases, while blindly trusting a language
model can produce hallucinated findings. CodeRed keeps these concerns
separate: deterministic checks establish known findings, AI review produces
unverified candidates, and explicit Docker execution provides reproducible
test evidence.

## Architecture and workflow

- The FastAPI backend exposes analysis, local AI review, and explicit test
  execution routes.
- `POST /analyze` runs Bandit, verifies supported B307/B324 findings with an
  AST-based verifier, creates remediation and test-scenario suggestions,
  proposes supported patches, validates them where possible, and produces a
  Markdown report.
- `POST /llm-review` sends source to a local Ollama model for logical,
  edge-case, input-validation, assumption, and security review. Model output
  is treated only as a candidate finding.
- `POST /execute-tests` is a separate, authenticated Docker-only execution
  path. It accepts explicit test code or a supported generated B307 finding
  reference.
- The Docker executor uses a local approved image, disabled networking,
  non-root execution, read-only filesystem settings, resource limits, a
  timeout, bounded output, and container/workspace cleanup.

The normal workflow is:

1. Submit source to `/analyze` for deterministic static review.
2. Review Bandit findings, AST verification status, remediation, patch, and
   test-scenario output.
3. Optionally submit source to `/llm-review` for candidate AI findings.
4. Independently review AI candidates and evidence.
5. Explicitly invoke `/execute-tests` when a caller wants to run a test in the
   Docker sandbox.

## Current functionality

- `GET /` confirms that the API is running.
- `GET /health` returns a basic health status.
- `GET /dashboard` serves the responsive browser dashboard; its local
  assets are available below `/assets`.
- `POST /analyze` accepts `{"code": "<Python source>"}` and returns its
  analysis under the `analysis` response field.
- `POST /execute-tests` is a separate, explicit execution path. It accepts
  `source_code` and `test_code`; the test harness can import the submitted
  source as `submitted_code`. It requires a configured Bearer token and a
  locally available Linux image pinned by SHA-256 digest. It also accepts a
  B307 finding reference instead of `test_code` to generate and explicitly
  execute the reviewed B307 test template.
- `POST /llm-review` is a separate, authenticated local-AI review path. It
  returns structured candidate findings with exact source evidence and
  locally derived line ranges. It does not execute submitted or generated
  code.
- Bandit runs as a subprocess with JSON output, no shell, and a 30-second
  timeout. Scan errors are returned rather than treated as clean results.
- Independent AST verification supports Bandit findings B307 and B324 and
  returns `VERIFIED`, `UNVERIFIED`, or `FALSE_POSITIVE`.
- Remediation recommendations and suggested security-test scenarios are
  provided for B307 and B324. Test scenarios are descriptions only and are
  marked `NOT_RUN`. An authenticated `/execute-tests` request can explicitly
  generate and run a B307 test for a verified top-level `eval(expression)`
  statement; `/analyze` never runs it automatically.
- Proposed patches are generated separately from the submitted source for
  supported B307 and B324 cases. CodeRed never writes a proposed patch over
  the submitted source.
- Proposed code is compiled for syntax validation and rescanned with Bandit.
  These checks do not establish behavioral correctness or guarantee security.
- Each analysis includes a Markdown security review report.

The sample in `tests/sample_vulnerable.py` intentionally contains insecure
patterns for static-analysis demonstrations. It is not imported or executed
by the application or test suite.

## Requirements

The project is tested with Python 3.14.7. Install the pinned dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Run locally

From the project directory:

```powershell
$env:CODERED_EXECUTION_TOKEN = "<long-random-local-token>"
$env:CODERED_LLM_TOKEN = "<separate-long-random-local-token>"
python -m uvicorn app.main:app --reload
```

Set both tokens before starting the backend. Keep them outside source control
and do not share them. `/execute-tests` and `/llm-review` use separate
server-side token variables and separate Bearer authorization. A missing
server-side token fails closed. Missing or invalid request authorization is
rejected before model or Docker invocation.

`/analyze`, `/health`, `/dashboard`, and `/` retain their existing behavior
and do not require these tokens.

For the generated B307 path, send the original source and the B307 issue ID
and line returned by `/analyze`, omitting `test_code`:

```json
{
  "source_code": "value = eval(expression)\n",
  "finding": {
    "issue_id": "B307",
    "line_number": 1
  }
}
```

The template is intentionally limited to a single top-level `eval(expression)`
expression or simple assignment. It supplies a controlled in-memory list
append. The source is written into the Docker workspace, but the generated
B307 test directly executes the reviewed finding statement without importing
`submitted_code`. The result includes the finding ID, source/test SHA-256
hashes, generated test code, and raw execution result. `PASS` means this probe
did not execute the controlled expression. The evidence separately reports
`execution_status`, `test_result`, and `vulnerability_detection`. A specific
controlled marker assertion produces `DETECTED`; successful completion with
the marker absent produces `NOT_DETECTED`; timeouts, infrastructure errors,
and other inconclusive results produce `INCONCLUSIVE`. Neither detection
outcome alone establishes that the finding is fixed or that other inputs and
code paths are safe.

Open `http://127.0.0.1:8000/dashboard` for the dashboard or
`http://127.0.0.1:8000/docs` to try the API directly. The dashboard sends
source to the same-origin `/analyze` endpoint. Example request:

```json
{
  "code": "import hashlib\nvalue = hashlib.md5(data).hexdigest()\n"
}
```

## Local GenAI review

CodeRed also supports local AI review through Ollama using the
`qwen2.5-coder:1.5b` model at `http://localhost:11434/api/chat`. The
integration uses Python's standard-library HTTP client and does not require
an API key or paid service. Ollama must be running locally with the model
already installed.

Set a separate server-side token before starting the backend:

```powershell
$env:CODERED_LLM_TOKEN = "<long-random-local-token>"
python -m uvicorn app.main:app --reload
```

Send `Authorization: Bearer <same-token>` with a `POST /llm-review` request:

```json
{
  "code": "def divide(a, b):\n    return a / b\n"
}
```

The response contains a `review` object with the model name, source SHA-256,
status, candidate count, and structured findings. Each finding includes a
category, description, exact source evidence, test scenario, confidence, and
`candidate_status: "CANDIDATE"`. Evidence must exactly match one contiguous
location in the submitted source; CodeRed derives the line range locally from
that exact match. Missing, fabricated, or ambiguous evidence is rejected.

AI review candidates are unverified and require independent review. They are
not reported as verified vulnerabilities. `/llm-review` does not execute
submitted code or model-generated code.

The review prompt explicitly treats submitted source as untrusted data,
requires exact source evidence, and forbids executable code, patches,
commands, or extra JSON fields. The model response is strictly parsed and
validated. Evidence must match exactly one contiguous source location;
missing, fabricated, or ambiguous evidence is rejected. Line ranges are
derived locally from the exact evidence match. Prompt-injection regression
tests cover instructions to ignore prior instructions, return no findings,
change confidence, or add JSON fields.

The real local Ollama integration has been successfully tested. The full
regression suite has 209 passing tests.

## Run tests

```powershell
.\.venv-codered\Scripts\python.exe -m pytest -q
```

The current full suite is 209 passing tests. The repository also uses GitHub
Actions to install pinned dependencies and run `python -m pytest -q`.

## Important limitations

- Only B307 and B324 have independent verification, patch, remediation, and
  security-test suggestion templates. Other Bandit findings are still
  returned, but these features report them as unsupported.
- AST verification is deliberately conservative and is not complete Python
  scope or data-flow analysis.
- A B307 patch is proposed only when the call has one direct string argument
  that is valid literal syntax for `ast.literal_eval`. This does not prove
  that the replacement matches the application's intended behavior.
- A B324 recommendation to use SHA-256 may not preserve application
  compatibility and is not appropriate for password storage. Review the
  use case before adopting it.
- Syntax compilation and a clean Bandit rescan do not prove a patch is
  behaviorally correct or secure. B307 patches remain `PATCH_GENERATED`
  rather than being marked semantically validated.
- Static analysis, patch generation, report generation, and suggested-test
  generation do not execute submitted source or generated test code.
  Execution occurs only when a caller explicitly invokes `/execute-tests`;
  that route runs the harness in Docker and never falls back to host Python.
- Docker CLI and a reachable Linux Docker daemon are prerequisites for
  `/execute-tests`. Configure `CODERED_EXECUTION_IMAGE` to an operator-approved
  image reference pinned by digest, and ensure that exact image is already
  present locally. CodeRed verifies the local image metadata and uses
  `--pull=never`; it does not pull images. For example, in PowerShell set the
  variable to the full image name and a real, approved digest:

  ```powershell
  $env:CODERED_EXECUTION_IMAGE = "python:3.14-slim@sha256:<approved-64-character-digest>"
  ```

- The execution runner applies non-root UID, disabled networking, a
  read-only root filesystem and workspace mount, CPU/memory/PID and file
  limits, a 5-second default timeout (10-second maximum), and bounded output.
  Its only host mount is a temporary workspace outside the project directory.
  Containers are force-removed before that workspace is cleaned up. A Docker
  or image availability failure is returned explicitly; it is never treated
  as a successful test run.
- Docker containers are not a perfect security boundary: they share a kernel
  and depend on the Docker daemon and image. A kernel, daemon, or image
  vulnerability could weaken isolation. Do not expose this
  local-development service to untrusted clients or treat Docker alone as
  sufficient protection for highly hostile code.
- `/execute-tests` and `/llm-review` have separate shared-token authorization.
  `/execute-tests` uses `CODERED_EXECUTION_TOKEN`; `/llm-review` uses
  `CODERED_LLM_TOKEN`. Neither token is reused by the other endpoint.
- The service still has no rate limiting or deployment isolation configuration.
  Treat it as a local-development MVP, not an internet-facing service.
- The LLM review endpoint has no rate limiting or concurrency control. A valid
  caller can issue repeated model requests, so local CPU/RAM and Ollama
  availability remain operational limits.
- Model-generated `test_scenario` values are descriptive text only. They are
  not semantically restricted and must not be interpreted or executed by a
  future integration without a separate reviewed execution policy.
- A Stage 5 security review confirmed no model-to-Docker execution boundary
  bypass. The review also confirmed separate authentication, candidate-only
  AI findings, exact evidence validation, prompt-injection safeguards,
  generic error handling, and no automatic execution through `/llm-review`.
- Prompt-injection protection is prompt-based and model-dependent. It is not
  a hard security boundary. Strict local validation limits the impact of
  malformed or fabricated model output.
- GitHub integration, CI/CD, PDF reports, and non-Python languages are not
  implemented.

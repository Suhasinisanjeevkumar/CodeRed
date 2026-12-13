# CodeRed

CodeRed is an early Python security-review MVP. It accepts Python source
through a FastAPI endpoint and returns Bandit findings, independent AST
verification, review recommendations, proposed patches, security-test
scenarios, and a Markdown report.

## Current functionality

- `GET /` confirms that the API is running.
- `GET /health` returns a basic health status.
- `GET /dashboard` serves the responsive browser dashboard; its local
  assets are available below `/assets`.
- `POST /analyze` accepts `{"code": "<Python source>"}` and returns its
  analysis under the `analysis` response field.
- Bandit runs as a subprocess with JSON output, no shell, and a 30-second
  timeout. Scan errors are returned rather than treated as clean results.
- Independent AST verification supports Bandit findings B307 and B324 and
  returns `VERIFIED`, `UNVERIFIED`, or `FALSE_POSITIVE`.
- Remediation recommendations and suggested security-test scenarios are
  provided for B307 and B324. Test scenarios are descriptions only and are
  marked `NOT_RUN`.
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
python -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/dashboard` for the dashboard or
`http://127.0.0.1:8000/docs` to try the API directly. The dashboard sends
source to the same-origin `/analyze` endpoint. Example request:

```json
{
  "code": "import hashlib\nvalue = hashlib.md5(data).hexdigest()\n"
}
```

## Run tests

```powershell
python -m pytest -q
```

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
- The service has no authentication, rate limiting, or deployment isolation
  configuration. Treat it as a local-development MVP, not an internet-facing
  service.
- GitHub integration, CI/CD, PDF reports, and non-Python languages are not
  implemented.

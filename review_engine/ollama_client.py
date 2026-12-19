import http.client
import json
import socket
from urllib.parse import urlsplit


OLLAMA_MODEL = "qwen2.5-coder:1.5b"
DEFAULT_OLLAMA_ENDPOINT = "http://localhost:11434/api/chat"
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 1024 * 1024
_EXPECTED_PATH = "/api/chat"
_EXPECTED_PORT = 11434
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class OllamaError(RuntimeError):
    """Base exception for local Ollama client failures."""


class OllamaConfigurationError(OllamaError):
    """The Ollama endpoint or request configuration is invalid."""


class OllamaConnectionError(OllamaError):
    """The local Ollama service could not be reached."""


class OllamaTimeoutError(OllamaConnectionError):
    """The local Ollama service did not respond before the timeout."""


class OllamaHTTPError(OllamaError):
    """Ollama returned an HTTP error or redirect."""


class OllamaResponseError(OllamaError):
    """Ollama returned a malformed or oversized response."""


def validate_ollama_endpoint(endpoint):
    if not isinstance(endpoint, str):
        raise OllamaConfigurationError(
            "Ollama endpoint must be text."
        )

    if "?" in endpoint or "#" in endpoint:
        raise OllamaConfigurationError(
            "Ollama endpoint cannot contain a query or fragment."
        )

    try:
        parsed = urlsplit(endpoint)
        port = parsed.port
    except ValueError as error:
        raise OllamaConfigurationError(
            "Ollama endpoint is malformed."
        ) from error

    if (
        parsed.scheme.lower() != "http"
        or parsed.hostname not in _LOOPBACK_HOSTS
        or port != _EXPECTED_PORT
        or parsed.path != _EXPECTED_PATH
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise OllamaConfigurationError(
            "Ollama endpoint must be loopback-only and use /api/chat."
        )

    return parsed.hostname, port, parsed.path


def _validate_messages(messages):
    if not isinstance(messages, list) or not messages:
        raise OllamaConfigurationError(
            "Ollama messages must be a non-empty list."
        )

    for message in messages:
        if not isinstance(message, dict):
            raise OllamaConfigurationError(
                "Ollama messages must contain dictionaries."
            )
        if set(message) != {"role", "content"}:
            raise OllamaConfigurationError(
                "Ollama messages require role and content only."
            )
        if (
            message["role"] not in {"system", "user", "assistant"}
            or not isinstance(message["content"], str)
        ):
            raise OllamaConfigurationError(
                "Ollama message role or content is invalid."
            )


def _validate_response(payload):
    if not isinstance(payload, dict):
        raise OllamaResponseError(
            "Ollama response must be a JSON object."
        )
    if payload.get("model") != OLLAMA_MODEL:
        raise OllamaResponseError(
            "Ollama response model is unexpected."
        )
    if payload.get("done") is not True:
        raise OllamaResponseError(
            "Ollama response is not a completed non-streaming result."
        )

    message = payload.get("message")
    if not isinstance(message, dict):
        raise OllamaResponseError(
            "Ollama response message is malformed."
        )
    if message.get("role") != "assistant":
        raise OllamaResponseError(
            "Ollama response role is unexpected."
        )
    if not isinstance(message.get("content"), str):
        raise OllamaResponseError(
            "Ollama response content is malformed."
        )
    return payload


class OllamaClient:
    def __init__(
        self,
        *,
        endpoint=DEFAULT_OLLAMA_ENDPOINT,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes=MAX_RESPONSE_BYTES,
        connection_factory=None,
    ):
        self._host, self._port, self._path = validate_ollama_endpoint(
            endpoint
        )
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds <= 0
        ):
            raise OllamaConfigurationError(
                "Ollama timeout must be a positive number."
            )
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise OllamaConfigurationError(
                "Ollama response limit must be a positive integer."
            )

        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._connection_factory = (
            connection_factory or http.client.HTTPConnection
        )

    def chat_json(self, messages):
        _validate_messages(messages)
        request_payload = {
            "model": OLLAMA_MODEL,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0,
                "num_predict": 2048,
            },
        }
        request_body = json.dumps(
            request_payload,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

        connection = None
        try:
            connection = self._connection_factory(
                self._host,
                self._port,
                timeout=self._timeout_seconds,
            )
            connection.request(
                "POST",
                self._path,
                body=request_body,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(request_body)),
                },
            )
            response = connection.getresponse()
            status = response.status
            if 300 <= status < 400:
                raise OllamaHTTPError(
                    "Ollama returned a redirect."
                )
            if status < 200 or status >= 300:
                raise OllamaHTTPError(
                    f"Ollama returned HTTP status {status}."
                )

            content_length = response.getheader("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except (TypeError, ValueError) as error:
                    raise OllamaResponseError(
                        "Ollama response length is malformed."
                    ) from error
                if declared_length < 0:
                    raise OllamaResponseError(
                        "Ollama response length is malformed."
                    )
                if declared_length > self._max_response_bytes:
                    raise OllamaResponseError(
                        "Ollama response exceeds the size limit."
                    )

            body = response.read(self._max_response_bytes + 1)
            if len(body) > self._max_response_bytes:
                raise OllamaResponseError(
                    "Ollama response exceeds the size limit."
                )
        except OllamaError:
            raise
        except (socket.timeout, TimeoutError) as error:
            raise OllamaTimeoutError(
                "Ollama request timed out."
            ) from error
        except (OSError, http.client.HTTPException) as error:
            raise OllamaConnectionError(
                "Could not communicate with local Ollama."
            ) from error
        finally:
            if connection is not None:
                connection.close()

        try:
            decoded = body.decode("utf-8")
        except UnicodeDecodeError as error:
            raise OllamaResponseError(
                "Ollama response is not UTF-8 JSON."
            ) from error
        try:
            payload = json.loads(decoded)
        except json.JSONDecodeError as error:
            raise OllamaResponseError(
                "Ollama response is malformed JSON."
            ) from error
        return _validate_response(payload)


def chat_json(
    messages,
    *,
    endpoint=DEFAULT_OLLAMA_ENDPOINT,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    max_response_bytes=MAX_RESPONSE_BYTES,
    connection_factory=None,
):
    return OllamaClient(
        endpoint=endpoint,
        timeout_seconds=timeout_seconds,
        max_response_bytes=max_response_bytes,
        connection_factory=connection_factory,
    ).chat_json(messages)

import json
import socket

import pytest

from review_engine.ollama_client import (
    DEFAULT_OLLAMA_ENDPOINT,
    OLLAMA_MODEL,
    OllamaClient,
    OllamaConfigurationError,
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaResponseError,
    OllamaTimeoutError,
    chat_json,
)


class FakeResponse:
    def __init__(
        self,
        *,
        status=200,
        body=b"",
        content_length=None,
    ):
        self.status = status
        self.body = body
        self.content_length = content_length
        self.read_size = None

    def getheader(self, name):
        if name == "Content-Length":
            return self.content_length
        return None

    def read(self, size):
        self.read_size = size
        return self.body[:size]


class FakeConnection:
    response = None
    request_error = None
    instances = []

    def __init__(self, host, port, timeout):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.method = None
        self.path = None
        self.body = None
        self.headers = None
        self.closed = False
        type(self).instances.append(self)

    def request(self, method, path, body, headers):
        if type(self).request_error is not None:
            raise type(self).request_error
        self.method = method
        self.path = path
        self.body = body
        self.headers = headers

    def getresponse(self):
        return type(self).response

    def close(self):
        self.closed = True


def valid_response():
    return {
        "model": OLLAMA_MODEL,
        "created_at": "2026-01-01T00:00:00Z",
        "message": {
            "role": "assistant",
            "content": '{"findings":[]}',
        },
        "done": True,
    }


def install_response(response):
    FakeConnection.response = response
    FakeConnection.request_error = None
    FakeConnection.instances = []
    return FakeConnection


def test_chat_json_sends_exact_non_streaming_request():
    response = FakeResponse(
        body=json.dumps(valid_response()).encode("utf-8"),
    )
    factory = install_response(response)
    messages = [
        {"role": "system", "content": "Review source."},
        {"role": "user", "content": "value = 1"},
    ]

    result = chat_json(
        messages,
        connection_factory=factory,
    )

    assert result == valid_response()
    connection = FakeConnection.instances[-1]
    assert connection.host == "localhost"
    assert connection.port == 11434
    assert connection.timeout == 30.0
    assert connection.method == "POST"
    assert connection.path == "/api/chat"
    assert connection.closed is True
    assert connection.headers["Accept"] == "application/json"
    assert connection.headers["Content-Type"] == "application/json"

    payload = json.loads(connection.body.decode("utf-8"))
    assert payload == {
        "model": OLLAMA_MODEL,
        "messages": messages,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0,
            "num_predict": 2048,
        },
    }


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://localhost:11434/api/chat",
        "http://example.com:11434/api/chat",
        "http://user@localhost:11434/api/chat",
        "http://localhost:11434/api/generate",
        "http://localhost:11434/api/chat?x=1",
        "http://localhost:11434/api/chat#fragment",
        "http://localhost:11435/api/chat",
    ],
)
def test_endpoint_validation_rejects_unapproved_urls(endpoint):
    with pytest.raises(OllamaConfigurationError):
        OllamaClient(endpoint=endpoint)


def test_loopback_alternate_host_is_accepted():
    response = FakeResponse(
        body=json.dumps(valid_response()).encode("utf-8"),
    )
    factory = install_response(response)

    result = OllamaClient(
        endpoint="http://127.0.0.1:11434/api/chat",
        connection_factory=factory,
    ).chat_json([{"role": "user", "content": "review"}])

    assert result == valid_response()
    assert FakeConnection.instances[-1].host == "127.0.0.1"


@pytest.mark.parametrize(
    "status",
    [301, 302, 307, 308],
)
def test_redirect_status_is_rejected(status):
    factory = install_response(FakeResponse(status=status))

    with pytest.raises(OllamaHTTPError, match="redirect"):
        OllamaClient(connection_factory=factory).chat_json(
            [{"role": "user", "content": "review"}]
        )


def test_http_error_is_rejected_without_response_body():
    factory = install_response(
        FakeResponse(status=500, body=b"secret response")
    )

    with pytest.raises(OllamaHTTPError, match="500"):
        OllamaClient(connection_factory=factory).chat_json(
            [{"role": "user", "content": "review"}]
        )


def test_connection_error_is_safe_and_does_not_expose_source():
    FakeConnection.response = None
    FakeConnection.request_error = OSError("secret-source")
    FakeConnection.instances = []

    with pytest.raises(OllamaConnectionError) as raised:
        OllamaClient(connection_factory=FakeConnection).chat_json(
            [{"role": "user", "content": "secret-source"}]
        )

    assert "secret-source" not in str(raised.value)


def test_timeout_is_classified_safely():
    FakeConnection.response = None
    FakeConnection.request_error = socket.timeout("timed out")
    FakeConnection.instances = []

    with pytest.raises(OllamaTimeoutError):
        OllamaClient(connection_factory=FakeConnection).chat_json(
            [{"role": "user", "content": "review"}]
        )


def test_malformed_json_is_rejected_without_exposing_body():
    factory = install_response(FakeResponse(body=b"{secret-response"))

    with pytest.raises(OllamaResponseError, match="malformed JSON"):
        OllamaClient(connection_factory=factory).chat_json(
            [{"role": "user", "content": "review"}]
        )


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"model": "other-model", "message": {}, "done": True},
        {
            "model": OLLAMA_MODEL,
            "message": {"role": "user", "content": "{}"},
            "done": True,
        },
        {
            "model": OLLAMA_MODEL,
            "message": {"role": "assistant", "content": "{}"},
            "done": False,
        },
        {
            "model": OLLAMA_MODEL,
            "message": {"role": "assistant"},
            "done": True,
        },
    ],
)
def test_ollama_response_structure_is_validated(payload):
    factory = install_response(
        FakeResponse(body=json.dumps(payload).encode("utf-8"))
    )

    with pytest.raises(OllamaResponseError):
        OllamaClient(connection_factory=factory).chat_json(
            [{"role": "user", "content": "review"}]
        )


def test_declared_response_size_limit_is_enforced():
    factory = install_response(
        FakeResponse(
            body=b"{}",
            content_length="11",
        )
    )

    with pytest.raises(OllamaResponseError, match="size limit"):
        OllamaClient(
            max_response_bytes=10,
            connection_factory=factory,
        ).chat_json([{"role": "user", "content": "review"}])


def test_actual_response_size_limit_is_enforced():
    factory = install_response(FakeResponse(body=b"12345678901"))

    with pytest.raises(OllamaResponseError, match="size limit"):
        OllamaClient(
            max_response_bytes=10,
            connection_factory=factory,
        ).chat_json([{"role": "user", "content": "review"}])


def test_invalid_message_request_is_rejected():
    with pytest.raises(OllamaConfigurationError):
        OllamaClient().chat_json(
            [{"role": "user", "content": "review", "extra": "no"}]
        )

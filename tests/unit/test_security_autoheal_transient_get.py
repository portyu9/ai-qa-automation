"""GitHub may close the connection before urllib receives an HTTP response."""

from __future__ import annotations

import http.client
import importlib
import urllib.error
from io import BytesIO
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock

import pytest


@pytest.fixture
def transport(monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, Mock, Mock]:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / ".github" / "scripts"))
    module = importlib.import_module("security_autoheal")
    send, sleep = Mock(), Mock()
    monkeypatch.setattr(module.urllib.request, "urlopen", send)
    monkeypatch.setattr(module.time, "sleep", sleep)
    return module, send, sleep


def test_current_main_disconnect_requires_an_authenticated_fresh_read(transport) -> None:
    module, send, sleep = transport
    api = module.GitHubApi("fixture-token", "portyu9/ai-qa-automation")
    sha = "a" * 40
    response = BytesIO(b'{"commit":{"sha":"' + sha.encode() + b'"}}')
    response.status = 200
    send.side_effect = [http.client.RemoteDisconnected(), response]
    assert module._current_main(api, {"baseBranch": "main"}) == sha
    assert send.call_count == 2
    for args, kwargs in send.call_args_list:
        request = args[0]
        assert request.get_method() == "GET"
        assert (
            request.full_url
            == "https://api.github.com/repos/portyu9/ai-qa-automation/branches/main"
        )
        assert request.get_header("Authorization") == "Bearer fixture-token"
        assert kwargs["timeout"] == 30
    sleep.assert_called_once_with(module.TRANSIENT_GET_DELAY_SECONDS)


def test_disconnect_and_transient_http_share_one_read_budget(transport) -> None:
    module, send, sleep = transport
    api = module.GitHubApi("fixture-token", "portyu9/ai-qa-automation")
    send.side_effect = [
        http.client.RemoteDisconnected(),
        urllib.error.HTTPError(api.root, 503, "unavailable", {}, BytesIO()),
        http.client.RemoteDisconnected(),
    ]
    with pytest.raises(http.client.RemoteDisconnected):
        api.get("/branches/main")
    assert send.call_count == 3
    assert sleep.call_count == 2


@pytest.mark.parametrize("method", ["POST", "PATCH", "PUT", "DELETE", "GET"])
def test_disconnected_write_or_request_with_body_is_never_replayed(transport, method: str) -> None:
    module, send, sleep = transport
    api = module.GitHubApi("fixture-token", "portyu9/ai-qa-automation")
    send.side_effect = http.client.RemoteDisconnected()
    with pytest.raises(http.client.RemoteDisconnected):
        api.request(method, "/issues/7", None if method == "DELETE" else {"state": "closed"})
    send.assert_called_once()
    sleep.assert_not_called()


def test_other_protocol_errors_are_not_disconnects(transport) -> None:
    module, send, sleep = transport
    api = module.GitHubApi("fixture-token", "portyu9/ai-qa-automation")
    send.side_effect = http.client.BadStatusLine("invalid")
    with pytest.raises(http.client.BadStatusLine):
        api.get("/branches/main")
    send.assert_called_once()
    sleep.assert_not_called()


@pytest.mark.parametrize("status", [401, 403, 404, 429])
def test_authorization_and_policy_errors_are_terminal(transport, status: int) -> None:
    module, send, sleep = transport
    api = module.GitHubApi("fixture-token", "portyu9/ai-qa-automation")
    send.side_effect = urllib.error.HTTPError(api.root, status, "blocked", {}, BytesIO())
    with pytest.raises(module.AutohealError, match=f"failed HTTP {status}"):
        api.get("/branches/main")
    send.assert_called_once()
    sleep.assert_not_called()

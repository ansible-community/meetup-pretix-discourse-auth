from __future__ import annotations

import base64
import hashlib
import hmac
import pytest
import time
from contextlib import nullcontext
from django.test import RequestFactory
from django_scopes import get_scope
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, parse_qsl, urlencode, urlparse

from pretix_discourse_auth import backend, views

SECRET = "test-sso-secret-that-is-long-enough-to-sign-callbacks"
EXTERNAL_ID = "123"
EMAIL = "attendee@example.org"
USERNAME = "attendee"


class Session(dict):
    def set_expiry(self, seconds: int) -> None:
        self.expiry = seconds


class QuerySet(list):
    def count(self) -> int:
        return len(self)

    def exists(self) -> bool:
        return bool(self)


@pytest.fixture
def callback_harness(monkeypatch):
    settings = SimpleNamespace(
        errors=(),
        organizer_error=None,
        organizer_slug="ansible-meetups",
        discourse_secret=SECRET,
        discourse_url="https://forum.example.org",
        api_key="api-key",
        api_username="system",
        api_timeout=10,
    )
    monkeypatch.setattr(views, "SETTINGS", settings)
    monkeypatch.setattr(views.cache, "add", Mock(return_value=True))
    monkeypatch.setattr(views.cache, "incr", Mock(return_value=1))
    monkeypatch.setattr(views, "get_client_ip", Mock(return_value="192.0.2.1"))
    monkeypatch.setattr(views.messages, "error", Mock())
    monkeypatch.setattr(views, "reverse", lambda _name: "/login/")
    monkeypatch.setattr(views, "redirect", lambda location: ("redirect", location))
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", Mock())
    monkeypatch.setattr(
        views,
        "_existing_user_privilege_flags",
        Mock(return_value=(False, False, False)),
    )
    monkeypatch.setattr(views, "_resolve_organizer", Mock(return_value=object()))
    monkeypatch.setattr(
        views,
        "_team_names_for_city_slugs",
        Mock(return_value={"london": "Ansible Meetup Organisers - London"}),
    )
    return settings


def make_callback(
    *,
    groups: str = "",
    confirmed_2fa: bool | str = False,
    email: str = EMAIL,
    username: str = USERNAME,
    name: str = "Attendee Example",
):
    nonce = "test-nonce"
    fields = {
        "nonce": nonce,
        "external_id": EXTERNAL_ID,
        "email": email,
        "username": username,
        "name": name,
        "groups": groups,
    }
    if confirmed_2fa:
        fields["confirmed_2fa"] = (
            confirmed_2fa if isinstance(confirmed_2fa, str) else "true"
        )
    payload = base64.b64encode(urlencode(fields).encode()).decode()
    signature = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    request = RequestFactory().get(
        "/_discourse/login/return/", {"sso": payload, "sig": signature}
    )
    request.session = Session(
        discourse_sso_nonce=nonce,
        discourse_sso_nonce_created=time.time(),
    )
    return request


def allow_moderation_check(monkeypatch, data=None):
    response = Mock(status_code=200)
    response.json.return_value = data or {
        "id": int(EXTERNAL_ID),
        "username": USERNAME,
    }
    monkeypatch.setattr(views.DiscourseApiClient, "get", Mock(return_value=response))


def test_discourse_api_client_uses_configured_session_defaults(monkeypatch):
    client = views.DiscourseApiClient()
    get = Mock()
    monkeypatch.setattr(client.session, "get", get)

    client.get("/admin/users/42.json")

    get.assert_called_once_with(
        f"{client.base_url}admin/users/42.json",
        timeout=client.timeout,
        allow_redirects=False,
    )
    assert client.session.headers["Api-Key"] == views.SETTINGS.api_key
    assert client.session.headers["Api-Username"] == views.SETTINGS.api_username
    expected_user_agent = (
        "ansible-pretix-discourse-auth/0.1.0 "
        "(+https://github.com/ansible-community/meetup-pretix-discourse-auth)"
    )
    assert views.HTTP_USER_AGENT == expected_user_agent
    assert client.session.headers["User-Agent"] == expected_user_agent


def make_user():
    teams = Mock()
    teams.filter.side_effect = lambda **_kwargs: QuerySet()
    return SimpleNamespace(is_staff=False, teams=teams, refresh_from_db=Mock())


def test_attendee_login_succeeds_without_organizer_configuration(
    callback_harness, monkeypatch
):
    callback_harness.organizer_error = "bad organizer config"
    user = make_user()
    allow_moderation_check(monkeypatch)
    monkeypatch.setattr(
        views.User.objects, "get_or_create_for_backend", Mock(return_value=user)
    )
    login = Mock(return_value="login-success")
    monkeypatch.setattr(views, "process_login", login)

    request = make_callback()
    assert views.return_view(request) == "login-success"
    login.assert_called_once_with(request, user, keep_logged_in=False)
    assert request.session.expiry == 0
    assert views.cache.add.called


def test_authentication_url_signs_2fa_required_payload(monkeypatch):
    monkeypatch.setattr(
        backend,
        "SETTINGS",
        SimpleNamespace(
            errors=(),
            discourse_secret=SECRET,
            discourse_url="https://forum.example.org",
        ),
    )
    monkeypatch.setattr(backend, "reverse", lambda _name: "/_discourse/login/return/")
    request = RequestFactory().get("/control/login/")
    request.session = Session()

    url = backend.DiscourseAuthBackend().authentication_url(request)
    query = url.split("?", 1)[1]
    from urllib.parse import parse_qs

    params = parse_qs(query)
    payload = base64.b64decode(params["sso"][0]).decode("utf-8")
    fields = dict(pair.split("=", 1) for pair in payload.split("&"))
    expected_sig = hmac.new(
        SECRET.encode("utf-8"), params["sso"][0].encode("utf-8"), hashlib.sha256
    ).hexdigest()

    assert fields["require_2fa"] == "true"
    assert fields["return_sso_url"] == "http://testserver/_discourse/login/return/"
    assert request.session["discourse_sso_nonce"] == fields["nonce"]
    assert params["sig"] == [expected_sig]


def test_organizer_claim_requires_signed_2fa_before_api_or_user_writes(
    callback_harness, monkeypatch
):
    request = make_callback(groups="meetup-organisers-london")
    get_user = Mock()
    admin_api = Mock()
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    get_user.assert_not_called()
    admin_api.assert_not_called()
    views.messages.error.assert_called_once()


def test_bad_admin_api_credentials_fail_closed_before_user_creation(
    callback_harness, monkeypatch
):
    request = make_callback()
    response = Mock(status_code=403)
    monkeypatch.setattr(views.DiscourseApiClient, "get", Mock(return_value=response))
    get_user = Mock()
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)

    assert views.return_view(request) == ("redirect", "/login/")
    get_user.assert_not_called()


@pytest.mark.django_db
def test_organizer_login_resolves_team_and_requires_2fa(callback_harness, monkeypatch):
    request = make_callback(groups="meetup-organisers-london", confirmed_2fa=True)
    allow_moderation_check(monkeypatch)
    user = make_user()
    monkeypatch.setattr(
        views.User.objects, "get_or_create_for_backend", Mock(return_value=user)
    )
    team = SimpleNamespace(members=SimpleNamespace(add=Mock()))
    monkeypatch.setattr(
        views.Team,
        "objects",
        SimpleNamespace(filter=Mock(return_value=QuerySet([team]))),
    )
    login = Mock(return_value="login-success")
    monkeypatch.setattr(views, "process_login", login)

    assert views.return_view(request) == "login-success"
    team.members.add.assert_called_once_with(user)
    login.assert_called_once_with(request, user, keep_logged_in=False)


def test_missing_claimed_city_team_rejects_before_user_creation(
    callback_harness, monkeypatch
):
    request = make_callback(groups="meetup-organisers-london", confirmed_2fa=True)
    allow_moderation_check(monkeypatch)
    monkeypatch.setattr(views, "_team_names_for_city_slugs", Mock(return_value=None))
    get_user = Mock()
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)

    assert views.return_view(request) == ("redirect", "/login/")
    get_user.assert_not_called()


def test_team_names_for_city_slugs_resolves_normalized_team_names(monkeypatch):
    organizer = object()
    teams = Mock()
    teams.values_list.return_value = [
        "Ansible Meetup Organisers - London",
        "Ansible Meetup Organisers - New York",
        "Ansible Meetup Organisers - São Paulo",
        "Ansible Meetup Organisers - Ansible Benelux",
    ]
    team_filter = Mock(return_value=teams)
    monkeypatch.setattr(views.Team, "objects", SimpleNamespace(filter=team_filter))

    assert views._team_names_for_city_slugs(
        organizer, {"london", "newyork", "saopaulo", "benelux"}
    ) == {
        "london": "Ansible Meetup Organisers - London",
        "newyork": "Ansible Meetup Organisers - New York",
        "saopaulo": "Ansible Meetup Organisers - São Paulo",
        "benelux": "Ansible Meetup Organisers - Ansible Benelux",
    }
    team_filter.assert_called_once_with(
        organizer=organizer, name__startswith=views.TEAM_NAME_PREFIX
    )


def test_team_names_for_city_slugs_rejects_missing_and_ambiguous_matches(monkeypatch):
    teams = Mock()
    teams.values_list.return_value = [
        "Ansible Meetup Organisers - Sao Paulo",
        "Ansible Meetup Organisers - São Paulo",
    ]
    monkeypatch.setattr(
        views.Team, "objects", SimpleNamespace(filter=Mock(return_value=teams))
    )

    assert views._team_names_for_city_slugs(object(), {"london"}) is None
    assert views._team_names_for_city_slugs(object(), {"saopaulo"}) is None


def test_parser_rejects_duplicate_signed_parameters():
    payload = base64.b64encode(b"nonce=first&nonce=second").decode()

    with pytest.raises(ValueError, match="duplicate"):
        views._parse_sso(payload)


def test_tampered_signed_payload_is_rejected(callback_harness, monkeypatch):
    request = make_callback()
    request.GET = request.GET.copy()
    request.GET["sso"] = base64.b64encode(b"nonce=other").decode()
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    admin_api.assert_not_called()


def test_tampered_signature_is_rejected(callback_harness, monkeypatch):
    request = make_callback()
    request.GET = request.GET.copy()
    request.GET["sig"] = "0" * 64

    assert views.return_view(request) == ("redirect", "/login/")
    views.User.objects.get_or_create_for_backend.assert_not_called()


def test_invalid_utf8_payload_is_rejected(callback_harness, monkeypatch):
    payload = base64.b64encode(b"\xff").decode()
    signature = hmac.new(
        SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    request = RequestFactory().get(
        "/_discourse/login/return/", {"sso": payload, "sig": signature}
    )
    request.session = Session()

    assert views.return_view(request) == ("redirect", "/login/")
    views.messages.error.assert_called_once()


def test_oversized_group_claim_rejects_cleanly(callback_harness):
    request = make_callback(groups="x" * 8193)

    assert views.return_view(request) == ("redirect", "/login/")
    assert views.messages.error.called


@pytest.mark.parametrize(
    "email", ["anon123@anonymized.invalid", "ANON123@ANONYMIZED.INVALID"]
)
def test_anonymized_email_is_rejected(callback_harness, monkeypatch, email):
    request = make_callback(email=email, username="anondale")
    get_user = Mock()
    admin_api = Mock()
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    get_user.assert_not_called()
    admin_api.assert_not_called()


def test_legitimate_anon_username_is_not_anonymized(callback_harness, monkeypatch):
    request = make_callback(username="anondale")
    allow_moderation_check(monkeypatch)
    user = make_user()
    monkeypatch.setattr(
        views.User.objects, "get_or_create_for_backend", Mock(return_value=user)
    )
    monkeypatch.setattr(views, "process_login", Mock(return_value="login-success"))

    assert views.return_view(request) == "login-success"


@pytest.mark.parametrize("nonce_age", [-1, views.NONCE_MAX_AGE_SECONDS + 1])
def test_future_and_expired_nonces_are_rejected(
    callback_harness, monkeypatch, nonce_age
):
    request = make_callback()
    request.session["discourse_sso_nonce_created"] = time.time() - nonce_age
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    admin_api.assert_not_called()


def test_replayed_nonce_is_rejected(callback_harness, monkeypatch):
    request = make_callback()
    monkeypatch.setattr(
        views.cache,
        "add",
        Mock(
            side_effect=lambda key, *_args, **_kwargs: (
                not key.startswith("discourse-sso-used:")
            )
        ),
    )
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    admin_api.assert_not_called()


@pytest.mark.parametrize(
    ("field", "value", "expected_message", "reason"),
    [
        (
            "silenced_till",
            "2026-10-08T12:00:00Z",
            "Account blocked: Moderation (silenced).",
            "R10: Silenced user",
        ),
        (
            "suspended_till",
            "2026-10-08T12:00:00Z",
            "Account blocked: Moderation (suspended).",
            "R11: Suspended user",
        ),
    ],
)
def test_moderation_reasons_are_distinguished(
    callback_harness, monkeypatch, caplog, field, value, expected_message, reason
):
    request = make_callback()
    allow_moderation_check(
        monkeypatch,
        {"id": int(EXTERNAL_ID), "username": USERNAME, field: value},
    )
    get_user = Mock()
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)

    assert views.return_view(request) == ("redirect", "/login/")
    assert views.messages.error.call_args.args[1] == expected_message
    assert reason in caplog.text
    get_user.assert_not_called()


@pytest.mark.parametrize("field", ["silenced_till", "suspended_till"])
@pytest.mark.parametrize("value", [42, ""])
def test_malformed_moderation_fields_fail_closed(
    callback_harness, monkeypatch, field, value
):
    request = make_callback()
    allow_moderation_check(
        monkeypatch,
        {"id": int(EXTERNAL_ID), "username": USERNAME, field: value},
    )
    get_user = Mock()
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)

    assert views.return_view(request) == ("redirect", "/login/")
    get_user.assert_not_called()


@pytest.mark.parametrize("assertion", ["True", "TRUE", "false", ""])
def test_privileged_login_rejects_noncanonical_2fa_assertion(
    callback_harness, monkeypatch, assertion
):
    request = make_callback(confirmed_2fa=assertion)
    monkeypatch.setattr(
        views,
        "_existing_user_privilege_flags",
        Mock(return_value=(False, True, False)),
    )
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    admin_api.assert_not_called()


def test_utf8_display_name_is_preserved(callback_harness, monkeypatch):
    request = make_callback()
    fields = {
        "nonce": "test-nonce",
        "external_id": EXTERNAL_ID,
        "email": EMAIL,
        "username": USERNAME,
        "name": "José Łódź",
        "groups": "",
    }
    payload = base64.b64encode(urlencode(fields).encode("utf-8")).decode()
    request.GET = request.GET.copy()
    request.GET["sso"] = payload
    request.GET["sig"] = hmac.new(
        SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    allow_moderation_check(monkeypatch)
    user = make_user()
    get_user = Mock(return_value=user)
    monkeypatch.setattr(views.User.objects, "get_or_create_for_backend", get_user)
    monkeypatch.setattr(views, "process_login", Mock(return_value="login-success"))

    assert views.return_view(request) == "login-success"
    assert get_user.call_args.kwargs["set_always"]["fullname"] == "José Łódź"


def test_rate_limit_returns_429_with_retry_after(callback_harness, monkeypatch):
    request = RequestFactory().get("/_discourse/login/return/")
    monkeypatch.setattr(views.cache, "incr", Mock(return_value=11))

    response = views._rate_limit_response(request)

    assert response.status_code == 429
    assert response["Retry-After"] == "60"


def test_bad_signature_counts_double_toward_rate_limit(callback_harness, monkeypatch):
    request = make_callback()
    request.GET = request.GET.copy()
    request.GET["sig"] = "0" * 64
    monkeypatch.setattr(views.cache, "incr", Mock(side_effect=[9, 11]))

    response = views.return_view(request)

    assert response.status_code == 429
    assert [call.args[1] for call in views.cache.incr.call_args_list] == [1, 1]


def test_rate_limiter_cache_failure_fails_closed(callback_harness, monkeypatch):
    request = RequestFactory().get("/_discourse/login/return/")
    monkeypatch.setattr(views.cache, "incr", Mock(side_effect=RuntimeError))

    response = views._rate_limit_response(request)

    assert response.status_code == 503


@pytest.mark.django_db
def test_stale_city_team_membership_is_removed(callback_harness, monkeypatch):
    request = make_callback(groups="meetup-organisers-london", confirmed_2fa=True)
    allow_moderation_check(monkeypatch)
    stale_team = SimpleNamespace(
        name=f"{views.TEAM_NAME_PREFIX}Paris",
        members=SimpleNamespace(remove=Mock()),
    )
    city_team = SimpleNamespace(
        name=f"{views.TEAM_NAME_PREFIX}London",
        members=SimpleNamespace(add=Mock()),
    )
    user_teams = Mock()

    def filter_user_teams(**kwargs):
        if kwargs.get("name") == views.STAFF_TEAM_NAME:
            return QuerySet()
        if "name__startswith" in kwargs:
            return QuerySet([stale_team])
        return QuerySet()

    user_teams.filter.side_effect = filter_user_teams
    user = SimpleNamespace(
        is_staff=False,
        teams=user_teams,
        refresh_from_db=Mock(),
    )
    monkeypatch.setattr(
        views.User.objects, "get_or_create_for_backend", Mock(return_value=user)
    )
    monkeypatch.setattr(
        views.Team,
        "objects",
        SimpleNamespace(filter=Mock(return_value=QuerySet([city_team]))),
    )
    monkeypatch.setattr(views, "process_login", Mock(return_value="login-success"))

    assert views.return_view(request) == "login-success"
    city_team.members.add.assert_called_once_with(user)
    stale_team.members.remove.assert_called_once_with(user)


def test_nonce_mismatch_counts_double_toward_rate_limit(callback_harness, monkeypatch):
    request = make_callback()
    request.session["discourse_sso_nonce"] = "different-nonce"
    monkeypatch.setattr(views.cache, "incr", Mock(side_effect=[1, 2]))

    assert views.return_view(request) == ("redirect", "/login/")
    assert [call.args[1] for call in views.cache.incr.call_args_list] == [1, 1]


@pytest.mark.parametrize(
    "privilege_flags",
    [
        (True, False, False),
        (False, True, False),
        (False, False, True),
    ],
    ids=["pretix-site-staff", "pretix-staff-team", "existing-city-team"],
)
def test_every_existing_privileged_user_requires_discord_2fa(
    callback_harness,
    monkeypatch,
    privilege_flags,
):
    request = make_callback()
    monkeypatch.setattr(
        views,
        "_existing_user_privilege_flags",
        Mock(return_value=privilege_flags),
    )
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.return_view(request) == ("redirect", "/login/")
    admin_api.assert_not_called()
    views.User.objects.get_or_create_for_backend.assert_not_called()


def test_forum_checkout_session_is_bound_to_active_customer_and_organizer():
    class Session(dict):
        session_key = "session-1"

    event = SimpleNamespace(organizer_id=7)
    customer = SimpleNamespace(
        is_active=True,
        organizer_id=7,
        external_identifier=backend.forum_customer_identifier(EXTERNAL_ID),
    )
    request = SimpleNamespace(
        customer=customer,
        session=Session(
            {
                backend.checkout_auth_session_key(7): backend.forum_customer_identifier(
                    EXTERNAL_ID
                ),
                backend.checkout_auth_session_binding_key(7): "session-1",
            }
        ),
    )

    assert backend.has_forum_checkout_auth(request, event)
    request.session.session_key = "session-after-logout"
    assert not backend.has_forum_checkout_auth(request, event)
    request.session.session_key = "session-1"

    request.session[backend.checkout_auth_session_key(7)] = "another-user"
    assert not backend.has_forum_checkout_auth(request, event)

    request.session[backend.checkout_auth_session_key(7)] = (
        backend.forum_customer_identifier(EXTERNAL_ID)
    )
    customer.organizer_id = 8
    assert not backend.has_forum_checkout_auth(request, event)

    customer.organizer_id = 7
    customer.is_active = False
    assert not backend.has_forum_checkout_auth(request, event)


@pytest.mark.parametrize(
    "canonical_url",
    [
        "/ansible-meetups/my-event/checkout/discourse_sso",
        "https://tickets.example.org/my-event/checkout/discourse_sso",
    ],
)
def test_checkout_return_url_accepts_server_generated_path_and_event_domain(
    monkeypatch, canonical_url
):
    event = SimpleNamespace()
    monkeypatch.setattr(views, "eventreverse", Mock(return_value=canonical_url))

    assert views._is_checkout_step_url(event, canonical_url, "")


def test_checkout_return_url_rejects_unexpected_external_url(monkeypatch):
    event = SimpleNamespace()
    monkeypatch.setattr(
        views,
        "eventreverse",
        Mock(
            return_value="https://tickets.example.org/my-event/checkout/discourse_sso"
        ),
    )

    assert not views._is_checkout_step_url(event, "https://evil.example/checkout", "")


def test_checkout_return_url_keeps_widget_namespace(monkeypatch):
    event = SimpleNamespace()
    reverse = Mock(
        return_value="/ansible-meetups/my-event/w/opaque/checkout/discourse_sso"
    )
    monkeypatch.setattr(views, "eventreverse", reverse)

    assert views._is_checkout_step_url(
        event,
        "/ansible-meetups/my-event/w/opaque/checkout/discourse_sso",
        "opaque",
    )
    reverse.assert_called_once_with(
        event,
        "presale:event.checkout",
        kwargs={"step": "discourse_sso", "cart_namespace": "opaque"},
    )


def test_checkout_start_preserves_cart_and_creates_signed_forum_request(
    callback_harness, monkeypatch
):
    next_url = "/ansible-meetups/test/checkout/discourse_sso"
    request = RequestFactory().get(
        "/_discourse/checkout/start/",
        {
            "organizer": "ansible-meetups",
            "event": "test",
            "next": next_url,
        },
    )
    request.session = Session(
        current_cart_event_10="cart-id",
        carts={"cart-id": {}},
    )
    organizer = SimpleNamespace(pk=1, slug="ansible-meetups")
    event = SimpleNamespace(
        pk=10,
        organizer=organizer,
        settings=SimpleNamespace(get=Mock(return_value=True)),
    )
    monkeypatch.setattr(views.Organizer.objects, "get", Mock(return_value=organizer))

    def get_event(**kwargs):
        assert get_scope().get("organizer") is organizer
        assert kwargs == {"organizer": organizer, "slug": "test"}
        return event

    monkeypatch.setattr(views.Event.objects, "get", Mock(side_effect=get_event))
    monkeypatch.setattr(
        views,
        "reverse",
        lambda _name: "/_discourse/checkout/return/",
    )
    monkeypatch.setattr(
        views,
        "eventreverse",
        Mock(return_value=next_url),
    )

    def filter_cart(**kwargs):
        assert get_scope().get("organizer") is organizer
        assert kwargs == {"event": event, "cart_id": "cart-id"}
        return SimpleNamespace(exists=Mock(return_value=True))

    monkeypatch.setattr(
        views.CartPosition.objects,
        "filter",
        Mock(side_effect=filter_cart),
    )

    result = views.checkout_start(request)

    assert result[0] == "redirect"
    assert get_scope() == {}
    assert result[1].startswith("https://forum.example.org/session/sso_provider?")
    assert request.session["discourse_checkout_sso_event_id"] == event.pk
    assert request.session["discourse_checkout_sso_organizer_id"] == organizer.pk
    assert request.session["discourse_checkout_sso_cart_id"] == "cart-id"
    assert request.session["discourse_checkout_sso_next"] == next_url
    query = parse_qs(urlparse(result[1]).query)
    payload = base64.b64decode(query["sso"][0]).decode()
    fields = dict(parse_qsl(payload))
    assert fields["nonce"] == request.session["discourse_checkout_sso_nonce"]
    assert fields["return_sso_url"].endswith("/_discourse/checkout/return/")
    expected = hmac.new(
        SECRET.encode(), query["sso"][0].encode(), hashlib.sha256
    ).hexdigest()
    assert query["sig"] == [expected]


class CheckoutSession(dict):
    session_key = "before-login"

    def cycle_key(self):
        self.session_key = "session-key"


def make_checkout_callback(*, nonce="checkout-nonce", payload_fields=None):
    fields = {"nonce": nonce, **(payload_fields or {})}
    payload = base64.b64encode(urlencode(fields).encode()).decode()
    signature = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    request = RequestFactory().get(
        "/_discourse/checkout/return/", {"sso": payload, "sig": signature}
    )
    request.session = CheckoutSession(
        discourse_checkout_sso_nonce=nonce,
        discourse_checkout_sso_nonce_created=time.time(),
        discourse_checkout_sso_event_id=10,
        discourse_checkout_sso_organizer_id=1,
        discourse_checkout_sso_cart_session_key="current_cart_event_10",
        discourse_checkout_sso_cart_id="cart-id",
        discourse_checkout_sso_next="/ansible-meetups/test/checkout/discourse_sso",
        current_cart_event_10="cart-id",
        carts={"cart-id": {}},
    )
    return request


def test_checkout_callback_cancelled_sso_fails_closed(callback_harness):
    request = make_checkout_callback(payload_fields={"failed": "true"})

    assert views.checkout_return(request) == (
        "redirect",
        "/ansible-meetups/test/checkout/discourse_sso",
    )
    assert views.messages.error.called
    assert "discourse_checkout_sso_nonce" not in request.session


def test_checkout_callback_tampered_signature_is_rejected(
    callback_harness, monkeypatch
):
    request = make_checkout_callback(
        payload_fields={
            "external_id": EXTERNAL_ID,
            "email": EMAIL,
            "username": USERNAME,
            "name": "Attendee Example",
        }
    )
    request.GET = request.GET.copy()
    request.GET["sig"] = "0" * 64
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.checkout_return(request) == (
        "redirect",
        "/ansible-meetups/test/checkout/discourse_sso",
    )
    admin_api.assert_not_called()
    assert views.messages.error.called
    assert "discourse_checkout_sso_nonce" not in request.session


def test_checkout_callback_replay_is_rejected(callback_harness, monkeypatch):
    request = make_checkout_callback()
    monkeypatch.setattr(
        views.cache,
        "add",
        Mock(
            side_effect=lambda key, *_args, **_kwargs: (
                not key.startswith("discourse-sso-used:")
            )
        ),
    )

    assert views.checkout_return(request) == (
        "redirect",
        "/ansible-meetups/test/checkout/discourse_sso",
    )
    assert views.messages.error.called


@pytest.mark.parametrize(
    "nonce_age",
    [-1, views.NONCE_MAX_AGE_SECONDS + 1],
    ids=["future", "expired"],
)
def test_checkout_callback_invalid_nonce_is_rejected(
    callback_harness, monkeypatch, nonce_age
):
    request = make_checkout_callback()
    request.session["discourse_checkout_sso_nonce_created"] = time.time() - nonce_age
    admin_api = Mock()
    monkeypatch.setattr(views.DiscourseApiClient, "get", admin_api)

    assert views.checkout_return(request) == (
        "redirect",
        "/ansible-meetups/test/checkout/discourse_sso",
    )
    admin_api.assert_not_called()


def test_checkout_callback_links_forum_customer_and_restores_cart(
    callback_harness, monkeypatch
):
    request = make_checkout_callback(
        payload_fields={
            "external_id": EXTERNAL_ID,
            "email": EMAIL,
            "username": USERNAME,
            "name": "Attendee Example",
            "groups": "",
        }
    )
    organizer = SimpleNamespace(pk=1, slug="ansible-meetups")
    organizer.customers = Mock()
    customer = SimpleNamespace(
        pk=20,
        is_active=True,
        email=EMAIL,
        name_parts={},
        is_verified=False,
        set_unusable_password=Mock(),
        save=Mock(),
    )
    matching_customer = SimpleNamespace(first=Mock(return_value=customer))

    def find_customer(**kwargs):
        assert get_scope().get("organizer") is organizer
        assert kwargs == {"external_identifier": "forum:123"}
        return matching_customer

    organizer.customers.filter.side_effect = find_customer
    event = SimpleNamespace(
        pk=10,
        organizer_id=1,
        settings=SimpleNamespace(get=Mock(return_value=True)),
    )
    organizer_manager = Mock()
    organizer_manager.get.return_value = organizer
    organizer_manager.select_for_update.return_value.get.return_value = organizer
    monkeypatch.setattr(views.Organizer, "objects", organizer_manager)

    def get_event(**kwargs):
        assert get_scope().get("organizer") is organizer
        assert kwargs == {"pk": 10, "organizer": organizer}
        return event

    monkeypatch.setattr(views.Event.objects, "get", Mock(side_effect=get_event))

    def filter_cart(**kwargs):
        assert get_scope().get("organizer") is organizer
        assert kwargs == {"event": event, "cart_id": "cart-id"}
        return SimpleNamespace(exists=Mock(return_value=True))

    monkeypatch.setattr(
        views.CartPosition.objects,
        "filter",
        Mock(side_effect=filter_cart),
    )
    monkeypatch.setattr(views.transaction, "atomic", nullcontext)

    def customer_login_side_effect(request, _customer):
        request.session.clear()
        request.session.session_key = None

    monkeypatch.setattr(
        views,
        "customer_login",
        Mock(side_effect=customer_login_side_effect),
    )
    response = Mock(status_code=200)
    response.json.return_value = {"id": int(EXTERNAL_ID), "username": USERNAME}
    monkeypatch.setattr(views.DiscourseApiClient, "get", Mock(return_value=response))

    result = views.checkout_return(request)

    assert result == ("redirect", "/ansible-meetups/test/checkout/discourse_sso")
    assert get_scope() == {}
    assert customer.name_parts == {"full_name": "Attendee Example"}
    assert customer.is_verified is True
    customer.set_unusable_password.assert_called_once()
    customer.save.assert_called_once()
    views.customer_login.assert_called_once_with(request, customer)
    assert request.session["carts"]["cart-id"]["customer"] == customer.pk
    assert request.session["carts"]["cart-id"]["customer_mode"] == "login"
    assert request.session["current_cart_event_10"] == "cart-id"
    assert request.session[backend.checkout_auth_session_key(1)] == "forum:123"
    assert (
        request.session[backend.checkout_auth_session_binding_key(1)] == "session-key"
    )


def test_checkout_customer_does_not_link_existing_account_by_email():
    organizer = SimpleNamespace(customers=Mock())
    organizer.customers.filter.side_effect = [
        SimpleNamespace(first=Mock(return_value=None)),
        SimpleNamespace(exists=Mock(return_value=True)),
    ]

    with pytest.raises(ValueError, match="without the Forum ID"):
        views._checkout_customer(organizer, EXTERNAL_ID, EMAIL, "Attendee Example")


def test_checkout_customer_is_created_with_namespaced_forum_id(monkeypatch):
    organizer = SimpleNamespace(customers=Mock())
    organizer.customers.filter.side_effect = [
        SimpleNamespace(first=Mock(return_value=None)),
        SimpleNamespace(exists=Mock(return_value=False)),
    ]
    customer = SimpleNamespace(
        set_unusable_password=Mock(),
        save=Mock(),
    )
    create_customer = Mock(return_value=customer)
    monkeypatch.setattr(views, "Customer", create_customer)

    assert (
        views._checkout_customer(organizer, EXTERNAL_ID, EMAIL, "Attendee Example")
        is customer
    )
    assert create_customer.call_args.kwargs["external_identifier"] == "forum:123"
    assert create_customer.call_args.kwargs["name_parts"] == {
        "full_name": "Attendee Example"
    }
    customer.set_unusable_password.assert_called_once()
    customer.save.assert_called_once()

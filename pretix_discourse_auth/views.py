import base64
import binascii
import hashlib
import hmac
import logging
import math
import re
import requests
import secrets
import time
import unicodedata
from copy import deepcopy
from django.contrib import messages
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.http import HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from django_scopes import scope
from pretix.api.models import OAuthAccessToken
from pretix.base.models import CartPosition, Customer, Event, Team, User
from pretix.base.models.auth import EmailAddressTakenError
from pretix.base.models.organizer import Organizer, TeamAPIToken
from pretix.control.views.auth import process_login
from pretix.helpers.http import get_client_ip
from pretix.helpers.security import (
    Session2FASetupRequired,
    SessionInvalid,
    SessionPasswordChangeRequired,
    SessionReauthRequired,
    assert_session_valid,
)
from pretix.multidomain.urlreverse import eventreverse
from pretix.presale.utils import customer_login
from rest_framework import status, viewsets
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from urllib.parse import parse_qsl, urlencode

from .backend import (
    BOOTSTRAP_ADMIN_USERNAMES,
    BOOTSTRAP_ORGANIZER_SLUG,
    BOOTSTRAP_TEMPLATE_SLUG,
    DISCOURSE_USERNAME_RE,
    MAX_SSO_PAYLOAD_LENGTH,
    NONCE_MAX_AGE_SECONDS,
    ORGANISERS_GROUP_PREFIX,
    ORGANIZERS_GROUP_RE,
    RTBF_EMAIL_SUFFIX,
    SETTINGS,
    STAFF_TEAM_NAME,
    TEAM_NAME_PREFIX,
    checkout_auth_session_binding_key,
    checkout_auth_session_key,
    checkout_sso_required,
    forum_customer_identifier,
)

logger = logging.getLogger(__name__)

_LOGIN_URL = "control:auth.login"
_EXTERNAL_ID_RE = re.compile(r"^[0-9]{1,20}$")
_CALLBACK_RATE_LIMIT = 10
_CALLBACK_RATE_WINDOW_SECONDS = 60
_CHECKOUT_STATE_KEYS = (
    "discourse_checkout_sso_nonce",
    "discourse_checkout_sso_nonce_created",
    "discourse_checkout_sso_event_id",
    "discourse_checkout_sso_organizer_id",
    "discourse_checkout_sso_cart_session_key",
    "discourse_checkout_sso_cart_id",
    "discourse_checkout_sso_next",
)
HTTP_USER_AGENT = (
    "ansible-pretix-discourse-auth/0.1.0 "
    "(+https://github.com/ansible-community/meetup-pretix-discourse-auth)"
)


class DiscourseApiClient:
    """Per-request Requests session with shared Discourse API settings."""

    def __init__(self) -> None:
        self.base_url = f"{SETTINGS.discourse_url}/"
        self.timeout = SETTINGS.api_timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Api-Key": SETTINGS.api_key,
                "Api-Username": SETTINGS.api_username,
                "Accept": "application/json",
                "User-Agent": HTTP_USER_AGENT,
            }
        )

    def get(self, path: str, **kwargs):
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", False)
        return self.session.get(f"{self.base_url}{path.lstrip('/')}", **kwargs)


def _rate_limit_response(request, *, weight=1):
    """Count callback attempts by trusted client IP in the shared Django cache."""
    try:
        client_ip = get_client_ip(request)
        ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()
        key = f"discourse-sso-rate:{ip_hash}"
        cache.add(key, 0, timeout=_CALLBACK_RATE_WINDOW_SECONDS)
        attempts = cache.incr(key, weight)
    except Exception as exc:
        logger.error("Callback rate limiter unavailable: %s", type(exc).__name__)
        response = HttpResponse("Login is temporarily unavailable.", status=503)
        response["Retry-After"] = str(_CALLBACK_RATE_WINDOW_SECONDS)
        return response

    if attempts > _CALLBACK_RATE_LIMIT:
        logger.warning("Discourse SSO callback rate limit exceeded")
        response = HttpResponse(
            "Too many login attempts. Please try again later.", status=429
        )
        response["Retry-After"] = str(_CALLBACK_RATE_WINDOW_SECONDS)
        return response
    return None


def _reject(request, message, *, log_message=None, failed_attempt=False):
    if failed_attempt:
        rate_limit_response = _rate_limit_response(request, weight=1)
        if rate_limit_response is not None:
            return rate_limit_response
    if log_message:
        logger.warning(log_message)
    messages.error(request, message)
    return redirect(reverse(_LOGIN_URL))


def _resolve_organizer():
    if not SETTINGS.organizer_slug or SETTINGS.organizer_error:
        logger.error("Pretix organizer configuration is missing or invalid")
        return None
    try:
        return Organizer.objects.get(slug=SETTINGS.organizer_slug)
    except Organizer.DoesNotExist:
        logger.error(
            "Configured Pretix organizer %r does not exist", SETTINGS.organizer_slug
        )
        return None


def _forum_user_for_bootstrap(username):
    """Fetch and validate one configured Forum identity for Pretix provisioning."""
    if not DISCOURSE_USERNAME_RE.fullmatch(username) or username != username.lower():
        raise ValueError(f"Invalid configured Forum username {username!r}")
    client = DiscourseApiClient()
    profile_response = client.get(f"u/{username}.json")
    if profile_response.status_code != 200:
        raise ValueError(f"Forum profile lookup failed for {username!r}")
    profile = profile_response.json()
    profile_user = profile.get("user") if isinstance(profile, dict) else None
    external_id = profile_user.get("id") if isinstance(profile_user, dict) else None
    profile_username = (
        profile_user.get("username") if isinstance(profile_user, dict) else None
    )
    if (
        not isinstance(external_id, int)
        or isinstance(external_id, bool)
        or external_id < 1
        or not isinstance(profile_username, str)
        or profile_username.lower() != username
    ):
        raise ValueError(f"Forum profile response is invalid for {username!r}")

    detail_response = client.get(f"admin/users/{external_id}.json")
    if detail_response.status_code != 200:
        raise ValueError(f"Forum account lookup failed for {username!r}")
    account = detail_response.json()
    if (
        not isinstance(account, dict)
        or account.get("id") != external_id
        or not isinstance(account.get("username"), str)
        or account["username"].lower() != username
        or not isinstance(account.get("email"), str)
        or (
            account.get("name") is not None and not isinstance(account.get("name"), str)
        )
        or account.get("silenced_till")
        or account.get("suspended_till")
        or account["email"].lower().endswith(RTBF_EMAIL_SUFFIX)
    ):
        raise ValueError(f"Forum account data is invalid for {username!r}")
    email = account["email"].lower()
    try:
        validate_email(email)
    except ValidationError as exc:
        raise ValueError(f"Forum email is invalid for {username!r}") from exc
    name = account.get("name") or username
    return external_id, email, name[:200]


class BootstrapUserPermission(BasePermission):
    """Allow site admins and tokens that can manage Meetup teams or template settings."""

    message = (
        "Use a Pretix site-admin credential or an API token with access to "
        "the Meetup staff team, organizer teams, or template settings."
    )

    def has_permission(self, request, view):
        token = request.auth
        organizer_slug = request.resolver_match.kwargs.get("organizer")
        if not organizer_slug or organizer_slug != BOOTSTRAP_ORGANIZER_SLUG:
            return False
        try:
            organizer = Organizer.objects.get(slug=organizer_slug)
        except Organizer.DoesNotExist:
            return False
        template_event = Event.objects.filter(
            organizer=organizer, slug=BOOTSTRAP_TEMPLATE_SLUG
        ).first()
        if isinstance(token, TeamAPIToken):
            same_organizer = token.team.organizer_id == organizer.pk
            staff_team_token = (
                token.team.name == STAFF_TEAM_NAME
                and token.team.all_events
                and token.team.all_event_permissions
            )
            team_manager_token = token.has_organizer_permission(
                organizer, "organizer.teams:write"
            )
            template_settings_token = bool(
                template_event
                and token.has_event_permission(
                    organizer, template_event, "event.settings.general:write"
                )
            )
            return same_organizer and (
                staff_team_token or team_manager_token or template_settings_token
            )
        if not request.user.is_authenticated:
            return False
        try:
            assert_session_valid(request)
        except (
            SessionInvalid,
            SessionReauthRequired,
            Session2FASetupRequired,
            SessionPasswordChangeRequired,
        ):
            return False
        if isinstance(token, OAuthAccessToken):
            if (
                not token.allow_scopes(["write"])
                or not token.organizers.filter(pk=organizer.pk).exists()
            ):
                return False
        return (
            request.user.is_staff
            or request.user.has_organizer_permission(
                organizer, "organizer.teams:write", request=request
            )
            or (
                template_event is not None
                and request.user.has_event_permission(
                    organizer,
                    template_event,
                    "event.settings.general:write",
                    request=request,
                )
            )
        )


class BootstrapUsersViewSet(viewsets.ViewSet):
    """Create Pretix SSO accounts for the configured initial site administrators."""

    permission_classes = (BootstrapUserPermission,)

    def create(self, request, *args, **kwargs):
        accounts = []
        for username in BOOTSTRAP_ADMIN_USERNAMES:
            try:
                external_id, email, name = _forum_user_for_bootstrap(username)
                user = User.objects.get_or_create_for_backend(
                    "discourse",
                    str(external_id),
                    email,
                    set_always={"fullname": name},
                    set_on_creation={},
                )
            except EmailAddressTakenError:
                logger.error(
                    "Bootstrap account email conflicts for Forum user %s", username
                )
                return Response(
                    {"detail": f"Email conflict for Forum account {username!r}."},
                    status=status.HTTP_409_CONFLICT,
                )
            except (requests.RequestException, ValueError) as exc:
                logger.error(
                    "Could not bootstrap Forum account %s: %s",
                    username,
                    type(exc).__name__,
                )
                return Response(
                    {"detail": f"Could not verify Forum account {username!r}."},
                    status=status.HTTP_502_BAD_GATEWAY,
                )
            accounts.append(
                {
                    "forum_username": username,
                    "pretix_user_id": user.pk,
                    "is_staff": user.is_staff,
                }
            )
        return Response({"accounts": accounts}, status=status.HTTP_200_OK)


def _team_names_for_city_slugs(organizer, city_slugs):
    """Resolve Forum city slugs to unique, provisioned Pretix teams."""
    expected = set(city_slugs)
    matches_by_slug = {}
    with scope(organizer=organizer):
        team_names = list(
            Team.objects.filter(
                organizer=organizer, name__startswith=TEAM_NAME_PREFIX
            ).values_list("name", flat=True)
        )
    for team_name in team_names:
        city_name = team_name.removeprefix(TEAM_NAME_PREFIX)
        candidate_names = [city_name]
        if city_name.startswith("Ansible "):
            candidate_names.append(city_name.removeprefix("Ansible "))
        for candidate_name in candidate_names:
            normalized = unicodedata.normalize("NFKD", candidate_name)
            slug = "".join(
                character.lower()
                for character in normalized
                if character.isascii() and character.isalpha()
            )
            if slug in expected:
                matches_by_slug.setdefault(slug, []).append(team_name)
                break

    if any(len(matches_by_slug.get(slug, ())) != 1 for slug in expected):
        return None
    return {slug: matches_by_slug[slug][0] for slug in sorted(expected)}


def _existing_user_privilege_flags(external_id, email, organizer=None):
    user = User.objects.filter(
        auth_backend="discourse", auth_backend_identifier=external_id
    ).first()
    if user is None:
        user = User.objects.filter(
            auth_backend="discourse",
            auth_backend_identifier__isnull=True,
            email=email,
        ).first()
    if user is None:
        return False, False, False
    if organizer is None:
        organizer = _resolve_organizer()
    if organizer is None:
        return None, None, None
    with scope(organizer=organizer):
        staff_teams = user.teams.filter(name=STAFF_TEAM_NAME)
        if staff_teams.count() > 1:
            return None, None, None
        staff_team_member = staff_teams.exists()
        organizer_team_member = user.teams.filter(
            name__startswith=TEAM_NAME_PREFIX
        ).exists()
    return user.is_staff, staff_team_member, organizer_team_member


def _parse_sso(sso):
    decoded = base64.b64decode(sso, validate=True).decode("utf-8")
    pairs = parse_qsl(
        decoded, keep_blank_values=True, strict_parsing=True, max_num_fields=64
    )
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate SSO parameter")
    return dict(pairs)


def _checkout_redirect(request, location, message=None, *, failed_attempt=False):
    if failed_attempt:
        rate_limit_response = _rate_limit_response(request, weight=1)
        if rate_limit_response is not None:
            return rate_limit_response
    if message:
        messages.error(request, message)
    return redirect(location or reverse(_LOGIN_URL))


def _checkout_step_url(event, cart_namespace):
    """Build the canonical Forum sign-in step URL for a shop or widget cart."""
    kwargs = {"step": "discourse_sso"}
    if cart_namespace:
        kwargs["cart_namespace"] = cart_namespace
    return eventreverse(event, "presale:event.checkout", kwargs=kwargs)


def _is_checkout_step_url(event, next_url, cart_namespace):
    """Accept only the server-generated checkout step URL for this exact event/cart."""
    return isinstance(next_url, str) and next_url == _checkout_step_url(
        event, cart_namespace
    )


def checkout_start(request):
    """Start ForumConnect from an event checkout step while preserving its cart."""
    organizer_slug = request.GET.get("organizer", "")
    event_slug = request.GET.get("event", "")
    next_url = request.GET.get("next", "")
    cart_namespace = request.GET.get("cart_namespace", "")
    if (
        not organizer_slug
        or not event_slug
        or (
            cart_namespace and not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", cart_namespace)
        )
    ):
        return HttpResponse("Invalid checkout sign-in request.", status=400)

    try:
        organizer = Organizer.objects.get(slug=organizer_slug)
        with scope(organizer=organizer):
            event = Event.objects.get(organizer=organizer, slug=event_slug)
            if not _is_checkout_step_url(event, next_url, cart_namespace):
                return HttpResponse("Invalid checkout sign-in request.", status=400)
            if not checkout_sso_required(event):
                return HttpResponse(
                    "Forum sign-in is not enabled for this event.", status=400
                )

            cart_session_key = f"current_cart_event_{event.pk}"
            if cart_namespace:
                cart_session_key += f"_{cart_namespace}"
            cart_id = request.session.get(cart_session_key)
            carts = request.session.get("carts", {})
            if not isinstance(carts, dict) or not cart_id or cart_id not in carts:
                return _checkout_redirect(
                    request,
                    next_url,
                    _(
                        "Your cart could not be found. Please select your tickets again."
                    ),
                )
            if not CartPosition.objects.filter(event=event, cart_id=cart_id).exists():
                return _checkout_redirect(
                    request,
                    next_url,
                    _("Your cart is empty. Please select your tickets first."),
                )
    except (Organizer.DoesNotExist, Event.DoesNotExist):
        return HttpResponse("Event not found.", status=404)
    if SETTINGS.errors:
        return _checkout_redirect(
            request,
            next_url,
            _("Forum sign-in is temporarily unavailable. Please try again later."),
        )

    nonce = secrets.token_urlsafe(32)
    request.session["discourse_checkout_sso_nonce"] = nonce
    request.session["discourse_checkout_sso_nonce_created"] = time.time()
    request.session["discourse_checkout_sso_event_id"] = event.pk
    request.session["discourse_checkout_sso_organizer_id"] = organizer.pk
    request.session["discourse_checkout_sso_cart_session_key"] = cart_session_key
    request.session["discourse_checkout_sso_cart_id"] = cart_id
    request.session["discourse_checkout_sso_next"] = next_url

    callback_url = request.build_absolute_uri(
        reverse("plugins:pretix_discourse_auth:checkout_return")
    )
    payload = f"nonce={nonce}&return_sso_url={callback_url}&require_2fa=true"
    payload_b64 = base64.b64encode(payload.encode("utf-8")).decode("utf-8")
    signature = hmac.new(
        SETTINGS.discourse_secret.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return redirect(
        f"{SETTINGS.discourse_url}/session/sso_provider?"
        f"{urlencode({'sso': payload_b64, 'sig': signature})}"
    )


def _checkout_state(request):
    state = {key: request.session.pop(key, None) for key in _CHECKOUT_STATE_KEYS}
    request.session.modified = True
    return state


def _checkout_customer(organizer, external_id, email, name):
    """Get or create an account by immutable Forum ID; never link by email alone."""
    customer_identifier = forum_customer_identifier(external_id)
    customer = organizer.customers.filter(
        external_identifier=customer_identifier
    ).first()
    if customer is None:
        if organizer.customers.filter(email=email).exists():
            raise ValueError(
                "An existing customer account uses this email address without the Forum ID."
            )
        customer = Customer(
            organizer=organizer,
            email=email,
            external_identifier=customer_identifier,
            name_parts={"full_name": name},
            is_active=True,
            is_verified=True,
        )
        customer.set_unusable_password()
        try:
            customer.save()
        except IntegrityError as exc:
            raise ValueError(
                "The customer account could not be created safely."
            ) from exc
        return customer

    if not customer.is_active:
        raise ValueError("This Pretix customer account is disabled.")
    if (
        customer.email != email
        and organizer.customers.exclude(pk=customer.pk).filter(email=email).exists()
    ):
        raise ValueError("An existing customer account uses this email address.")
    customer.email = email
    customer.name_parts = {"full_name": name}
    customer.is_verified = True
    customer.set_unusable_password()
    customer.save()
    return customer


def checkout_return(request):
    """Verify the Forum response, bind the cart to a customer, and resume checkout."""
    rate_limit_response = _rate_limit_response(request)
    if rate_limit_response is not None:
        return rate_limit_response

    state = _checkout_state(request)
    next_url = state.get("discourse_checkout_sso_next")
    if not isinstance(next_url, str) or not next_url:
        return HttpResponse(
            _(
                "This checkout sign-in expired. Return to the event shop, select your tickets, and try again."
            ),
            status=400,
        )
    if SETTINGS.errors:
        return _checkout_redirect(
            request, next_url, _("Forum sign-in is not configured correctly.")
        )

    sso = request.GET.get("sso")
    signature = request.GET.get("sig")
    if (
        not sso
        or len(sso) > MAX_SSO_PAYLOAD_LENGTH
        or not signature
        or not re.fullmatch(r"[0-9a-f]{64}", signature)
    ):
        return _checkout_redirect(
            request, next_url, _("Invalid response from the Ansible Forum.")
        )

    expected_signature = hmac.new(
        SETTINGS.discourse_secret.encode("utf-8"), sso.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        return _checkout_redirect(
            request,
            next_url,
            _("Forum sign-in could not be verified."),
            failed_attempt=True,
        )

    try:
        parsed_sso = _parse_sso(sso)
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return _checkout_redirect(
            request, next_url, _("Invalid response from the Ansible Forum.")
        )
    if parsed_sso.get("failed") == "true":
        return _checkout_redirect(
            request, next_url, _("Forum sign-in was cancelled or denied.")
        )

    saved_nonce = state.get("discourse_checkout_sso_nonce")
    nonce_created = state.get("discourse_checkout_sso_nonce_created")
    callback_nonce = parsed_sso.get("nonce")
    if (
        not isinstance(saved_nonce, str)
        or not isinstance(callback_nonce, str)
        or not hmac.compare_digest(callback_nonce, saved_nonce)
        or isinstance(nonce_created, bool)
        or not isinstance(nonce_created, (int, float))
        or not math.isfinite(nonce_created)
    ):
        return _checkout_redirect(
            request,
            next_url,
            _("This Forum sign-in attempt has expired. Please try again."),
            failed_attempt=True,
        )
    nonce_age = time.time() - nonce_created
    if nonce_age < 0 or nonce_age > NONCE_MAX_AGE_SECONDS:
        return _checkout_redirect(
            request,
            next_url,
            _("This Forum sign-in attempt has expired. Please try again."),
            failed_attempt=True,
        )

    nonce_key = (
        "discourse-sso-used:" + hashlib.sha256(saved_nonce.encode("utf-8")).hexdigest()
    )
    try:
        nonce_claimed = cache.add(nonce_key, True, timeout=NONCE_MAX_AGE_SECONDS)
    except Exception as exc:
        logger.error("Atomic checkout nonce store failed: %s", type(exc).__name__)
        return _checkout_redirect(
            request,
            next_url,
            _("Forum sign-in is temporarily unavailable. Please try again."),
        )
    if not nonce_claimed:
        return _checkout_redirect(
            request,
            next_url,
            _("This Forum sign-in attempt has already been used."),
            failed_attempt=True,
        )

    external_id = parsed_sso.get("external_id", "")
    raw_email = parsed_sso.get("email", "")
    username = parsed_sso.get("username", "")
    name = parsed_sso.get("name") or username
    if (
        not isinstance(external_id, str)
        or not isinstance(raw_email, str)
        or not isinstance(username, str)
        or not isinstance(name, str)
        or not _EXTERNAL_ID_RE.fullmatch(external_id)
        or not DISCOURSE_USERNAME_RE.fullmatch(username.lower())
        or len(raw_email) > 190
        or len(name) > 200
    ):
        return _checkout_redirect(
            request,
            next_url,
            _("The Forum returned incomplete or invalid account details."),
        )
    email = raw_email.lower()
    try:
        validate_email(email)
    except ValidationError:
        return _checkout_redirect(
            request, next_url, _("The Forum returned an invalid email address.")
        )
    if email.endswith(RTBF_EMAIL_SUFFIX):
        return _checkout_redirect(
            request,
            next_url,
            _("This anonymized Forum account cannot register for tickets."),
        )

    raw_groups = parsed_sso.get("groups", "")
    if not isinstance(raw_groups, str) or len(raw_groups) > 8192:
        return _checkout_redirect(
            request, next_url, _("The Forum returned invalid account details.")
        )
    group_names = raw_groups.split(",") if raw_groups else []
    is_organizer = False
    for group_name in group_names:
        if group_name != group_name.strip():
            return _checkout_redirect(
                request, next_url, _("The Forum returned invalid account details.")
            )
        if group_name.startswith(ORGANISERS_GROUP_PREFIX):
            if ORGANIZERS_GROUP_RE.fullmatch(group_name) is None:
                return _checkout_redirect(
                    request,
                    next_url,
                    _("The Forum returned invalid organiser details."),
                )
            is_organizer = True

    organizer_id = state.get("discourse_checkout_sso_organizer_id")
    if not isinstance(organizer_id, int):
        return _checkout_redirect(
            request,
            next_url,
            _("This Forum sign-in attempt is invalid. Please try again."),
        )
    try:
        organizer = Organizer.objects.get(pk=organizer_id)
    except Organizer.DoesNotExist:
        return _checkout_redirect(
            request,
            next_url,
            _("The event for this sign-in attempt could not be found."),
        )
    privilege_flags = _existing_user_privilege_flags(
        external_id, email, organizer=organizer
    )
    if None in privilege_flags:
        return _checkout_redirect(
            request, next_url, _("Could not verify Pretix account access.")
        )
    is_privileged = is_organizer or any(privilege_flags)
    if is_privileged and parsed_sso.get("confirmed_2fa") != "true":
        return _checkout_redirect(
            request,
            next_url,
            _("This account must complete the Forum two-factor challenge."),
        )

    try:
        response = DiscourseApiClient().get(f"admin/users/{external_id}.json")
        if response.status_code != 200:
            raise requests.HTTPError(f"Unexpected HTTP status {response.status_code}")
        api_data = response.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error(
            "Discourse checkout security verification failed: %s", type(exc).__name__
        )
        return _checkout_redirect(
            request,
            next_url,
            _("Could not verify your Forum account. Please try again later."),
        )
    if (
        not isinstance(api_data, dict)
        or str(api_data.get("id")) != external_id
        or not isinstance(api_data.get("username"), str)
        or not api_data["username"]
        or any(
            field in api_data
            and api_data[field] is not None
            and (not isinstance(api_data[field], str) or not api_data[field])
            for field in ("silenced_till", "suspended_till")
        )
    ):
        return _checkout_redirect(
            request,
            next_url,
            _("Could not verify your Forum account. Please try again later."),
        )
    if api_data.get("silenced_till") or api_data.get("suspended_till"):
        return _checkout_redirect(
            request, next_url, _("This Forum account cannot register for tickets.")
        )

    event_id = state.get("discourse_checkout_sso_event_id")
    cart_session_key = state.get("discourse_checkout_sso_cart_session_key")
    cart_id = state.get("discourse_checkout_sso_cart_id")
    if (
        not isinstance(event_id, int)
        or not isinstance(cart_session_key, str)
        or not isinstance(cart_id, str)
    ):
        return _checkout_redirect(
            request,
            next_url,
            _("This Forum sign-in attempt is invalid. Please try again."),
        )
    carts = request.session.get("carts", {})
    cart = carts.get(cart_id) if isinstance(carts, dict) else None
    if (
        not isinstance(cart, dict)
        or cart_session_key not in request.session
        or request.session.get(cart_session_key) != cart_id
    ):
        return _checkout_redirect(
            request,
            next_url,
            _("Your cart could not be restored. Please select your tickets again."),
        )
    cart_snapshot = deepcopy(cart)

    try:
        with scope(organizer=organizer):
            event = Event.objects.get(pk=event_id, organizer=organizer)
            if not checkout_sso_required(event):
                return _checkout_redirect(
                    request,
                    next_url,
                    _("Forum sign-in is no longer enabled for this event."),
                )
            if not CartPosition.objects.filter(event=event, cart_id=cart_id).exists():
                return _checkout_redirect(
                    request,
                    next_url,
                    _(
                        "Your cart could not be restored. Please select your tickets again."
                    ),
                )
    except Event.DoesNotExist:
        return _checkout_redirect(
            request,
            next_url,
            _("The event for this sign-in attempt could not be found."),
        )

    try:
        with scope(organizer=organizer), transaction.atomic():
            organizer = Organizer.objects.select_for_update().get(pk=organizer.pk)
            customer = _checkout_customer(organizer, external_id, email, name)
    except ValueError as exc:
        logger.info("Forum checkout customer provisioning denied: %s", str(exc))
        return _checkout_redirect(request, next_url, _(str(exc)))

    request.organizer = organizer
    request.event = event
    with scope(organizer=organizer):
        customer_login(request, customer)
    if request.session.session_key is None:
        request.session.cycle_key()
    if request.session.get(cart_session_key) != cart_id:
        carts = request.session.get("carts", {})
        if not isinstance(carts, dict):
            carts = {}
        carts[cart_id] = cart_snapshot
        request.session["carts"] = carts
        request.session[cart_session_key] = cart_id
    cart = request.session["carts"][cart_id]
    cart["customer_mode"] = "login"
    cart["customer"] = customer.pk
    cart["customer_cart_tied_to_login"] = True
    request.session[checkout_auth_session_key(organizer.pk)] = (
        forum_customer_identifier(external_id)
    )
    request.session[checkout_auth_session_binding_key(organizer.pk)] = (
        request.session.session_key
    )
    request.session.modified = True
    return redirect(next_url)


def return_view(request):
    rate_limit_response = _rate_limit_response(request)
    if rate_limit_response is not None:
        return rate_limit_response

    sso = request.GET.get("sso")
    sig = request.GET.get("sig")
    if SETTINGS.errors:
        logger.error(
            "Discourse auth callback reached with invalid plugin configuration"
        )
        return _reject(
            request, _("Discourse authentication is not configured correctly.")
        )

    if (
        not sso
        or len(sso) > MAX_SSO_PAYLOAD_LENGTH
        or not sig
        or not re.fullmatch(r"[0-9a-f]{64}", sig)
    ):
        return _reject(
            request,
            _("Invalid response from Discourse."),
            log_message="Malformed SSO callback",
        )

    expected_sig = hmac.new(
        SETTINGS.discourse_secret.encode("utf-8"), sso.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return _reject(
            request,
            _("Signature mismatch. Authentication failed."),
            log_message="SSO signature mismatch",
            failed_attempt=True,
        )

    try:
        parsed_sso = _parse_sso(sso)
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return _reject(
            request,
            _("Could not decode Discourse response."),
            log_message="Malformed signed SSO payload",
        )

    if parsed_sso.get("failed") == "true":
        return _reject(request, _("Discourse authentication failed or was cancelled."))

    saved_nonce = request.session.pop("discourse_sso_nonce", None)
    nonce_created = request.session.pop("discourse_sso_nonce_created", None)
    callback_nonce = parsed_sso.get("nonce")
    if (
        not isinstance(saved_nonce, str)
        or not isinstance(callback_nonce, str)
        or not hmac.compare_digest(callback_nonce, saved_nonce)
        or isinstance(nonce_created, bool)
        or not isinstance(nonce_created, (int, float))
        or not math.isfinite(nonce_created)
    ):
        return _reject(
            request,
            _("Session expired or invalid nonce."),
            log_message="Invalid SSO nonce state",
            failed_attempt=True,
        )

    nonce_age = time.time() - nonce_created
    if nonce_age < 0 or nonce_age > NONCE_MAX_AGE_SECONDS:
        return _reject(
            request,
            _("Session expired or invalid nonce."),
            log_message="Expired or future SSO nonce",
            failed_attempt=True,
        )

    # Cache.add is an atomic one-time claim on supported Django cache backends,
    # preventing two concurrent callbacks from consuming the same nonce.
    nonce_key = (
        "discourse-sso-used:" + hashlib.sha256(saved_nonce.encode("utf-8")).hexdigest()
    )
    try:
        nonce_claimed = cache.add(nonce_key, True, timeout=NONCE_MAX_AGE_SECONDS)
    except Exception as exc:
        logger.error("Atomic nonce store failed: %s", type(exc).__name__)
        return _reject(
            request, _("Could not verify this login attempt. Please try again later.")
        )
    if not nonce_claimed:
        return _reject(
            request,
            _("Session expired or invalid nonce."),
            log_message="Replayed SSO nonce",
            failed_attempt=True,
        )

    external_id = parsed_sso.get("external_id", "")
    raw_email = parsed_sso.get("email", "")
    raw_username = parsed_sso.get("username", "")
    name = parsed_sso.get("name") or raw_username
    if (
        not isinstance(external_id, str)
        or not isinstance(raw_email, str)
        or not isinstance(raw_username, str)
        or not isinstance(name, str)
    ):
        return _reject(
            request,
            _("Incomplete or invalid identity data received."),
            log_message="Invalid SSO identity fields",
        )
    email = raw_email.lower()
    username = raw_username.lower()
    if (
        not _EXTERNAL_ID_RE.fullmatch(external_id)
        or not DISCOURSE_USERNAME_RE.fullmatch(username)
        or len(email) > 254
        or len(name) > 200
    ):
        return _reject(
            request,
            _("Incomplete or invalid identity data received."),
            log_message="Invalid SSO identity fields",
        )
    try:
        validate_email(email)
    except ValidationError:
        return _reject(
            request,
            _("Incomplete or invalid identity data received."),
            log_message="Invalid SSO email",
        )

    raw_groups = parsed_sso.get("groups", "")
    if not isinstance(raw_groups, str) or len(raw_groups) > 8192:
        return _reject(
            request,
            _("Invalid group data received."),
            log_message="Malformed SSO group claim",
        )
    group_names = raw_groups.split(",") if raw_groups else []
    city_slugs = set()
    for group_name in group_names:
        if group_name != group_name.strip():
            return _reject(
                request,
                _("Invalid group data received."),
                log_message="Malformed SSO group name",
            )
        if group_name.startswith(ORGANISERS_GROUP_PREFIX):
            match = ORGANIZERS_GROUP_RE.fullmatch(group_name)
            if match is None:
                return _reject(
                    request,
                    _("Invalid organiser group data received."),
                    log_message="Malformed organiser group claim",
                )
            city_slugs.add(match.group(1))
    is_organizer = bool(city_slugs)
    organizer = None
    if is_organizer and SETTINGS.organizer_error:
        return _reject(
            request,
            _(
                "Could not verify organiser access with Pretix. Please contact an administrator."
            ),
            log_message=SETTINGS.organizer_error,
        )
    if is_organizer:
        organizer = _resolve_organizer()
    if is_organizer and organizer is None:
        return _reject(
            request,
            _(
                "Could not verify organiser access with Pretix. Please contact an administrator."
            ),
            log_message=SETTINGS.organizer_error,
        )
    pretix_staff, staff_team_member, organizer_team_member = (
        _existing_user_privilege_flags(external_id, email, organizer=organizer)
    )
    if staff_team_member is None:
        return _reject(
            request,
            _("Could not verify Pretix staff access. Please contact an administrator."),
            log_message="User belongs to multiple Pretix staff teams",
        )
    if organizer_team_member and organizer is None:
        organizer = _resolve_organizer()
        if organizer is None:
            return _reject(
                request,
                _(
                    "Could not verify organiser access with Pretix. Please contact an administrator."
                ),
                log_message=SETTINGS.organizer_error,
            )
    privileged = (
        is_organizer or organizer_team_member or staff_team_member or pretix_staff
    )

    if privileged and parsed_sso.get("confirmed_2fa") != "true":
        return _reject(
            request,
            _(
                "Privileged account blocked: Discourse did not confirm two-factor authentication."
            ),
            log_message=f"DiscourseConnect did not attest 2FA for external_id={external_id}",
        )

    if email.endswith(RTBF_EMAIL_SUFFIX):
        return _reject(
            request,
            _("Account blocked: Anonymized account detected."),
            log_message="RTBF account attempted SSO",
        )

    try:
        response = DiscourseApiClient().get(f"admin/users/{external_id}.json")
        if response.status_code != 200:
            raise requests.HTTPError(f"Unexpected HTTP status {response.status_code}")
        data = response.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error("Discourse security verification failed: %s", type(exc).__name__)
        return _reject(
            request,
            _(
                "Could not verify security status with Discourse. Please try again later."
            ),
        )

    if (
        not isinstance(data, dict)
        or str(data.get("id")) != external_id
        or not isinstance(data.get("username"), str)
        or not data["username"]
        or any(
            field in data
            and data[field] is not None
            and (not isinstance(data[field], str) or not data[field])
            for field in ("silenced_till", "suspended_till")
        )
    ):
        return _reject(
            request,
            _(
                "Could not verify security status with Discourse. Please try again later."
            ),
            log_message="Malformed Discourse security response",
        )

    if data.get("silenced_till"):
        return _reject(
            request,
            _("Account blocked: Moderation (silenced)."),
            log_message=f"R10: Silenced user attempted SSO external_id={external_id}",
        )
    if data.get("suspended_till"):
        return _reject(
            request,
            _("Account blocked: Moderation (suspended)."),
            log_message=f"R11: Suspended user attempted SSO external_id={external_id}",
        )

    expected_team_names = []
    if is_organizer or organizer_team_member:
        if SETTINGS.organizer_error:
            return _reject(
                request,
                _(
                    "Could not verify organiser access with Pretix. Please contact an administrator."
                ),
                log_message=SETTINGS.organizer_error,
            )
        if organizer is None:
            organizer = _resolve_organizer()
        if organizer is None:
            return _reject(
                request,
                _(
                    "Could not verify organiser access with Pretix. Please contact an administrator."
                ),
            )
        team_names = _team_names_for_city_slugs(organizer, city_slugs)
        if team_names is None:
            return _reject(
                request,
                _(
                    "Could not verify organiser access with Pretix. Please contact an administrator."
                ),
                log_message=f"One or more organiser groups have no unique Pretix team: {sorted(city_slugs)}",
            )
        expected_team_names = list(team_names.values())

    try:
        user = User.objects.get_or_create_for_backend(
            "discourse",
            external_id,
            email,
            set_always={"fullname": name},
            set_on_creation={},
        )
    except EmailAddressTakenError:
        return _reject(
            request,
            _(
                "Email conflict: Another user with this email exists. Please contact an administrator."
            ),
            log_message=f"Email conflict during provisioning for external_id={external_id}",
        )

    if organizer is not None:
        with scope(organizer=organizer), transaction.atomic():
            teams_to_join = Team.objects.filter(
                organizer=organizer, name__in=expected_team_names
            )
            for team in teams_to_join:
                team.members.add(user)
            current_teams = user.teams.filter(
                organizer=organizer, name__startswith=TEAM_NAME_PREFIX
            )
            for team in current_teams:
                if team.name not in expected_team_names:
                    team.members.remove(user)

    # Recheck Pretix-owned privilege immediately before establishing the session.
    # This closes the window where an admin adds the user to the staff team during
    # the API and provisioning work above.
    user.refresh_from_db(fields=["is_staff"])
    if organizer is not None:
        with scope(organizer=organizer):
            staff_team_memberships = user.teams.filter(name=STAFF_TEAM_NAME).count()
            organizer_team_membership = user.teams.filter(
                name__startswith=TEAM_NAME_PREFIX
            ).exists()
    else:
        staff_team_memberships = 0
        organizer_team_membership = False
    if staff_team_memberships > 1:
        return _reject(
            request,
            _("Could not verify Pretix staff access. Please contact an administrator."),
            log_message="User belongs to multiple Pretix staff teams",
        )
    if (
        user.is_staff
        or staff_team_memberships == 1
        or organizer_team_membership
        or is_organizer
    ) and parsed_sso.get("confirmed_2fa") != "true":
        return _reject(
            request,
            _(
                "Privileged account blocked: Discourse did not confirm two-factor authentication."
            ),
            log_message=f"2FA assertion missing at session creation for external_id={external_id}",
        )

    response = process_login(request, user, keep_logged_in=False)
    # Pretix enforces the configured relative and absolute session timeouts.
    # Keep the browser cookie session-scoped so it is not persistent after close.
    request.session.set_expiry(0)
    return response

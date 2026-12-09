import base64
import hashlib
import hmac
import logging
import re
import secrets
import time
from dataclasses import dataclass
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from pretix.base.auth import BaseAuthBackend
from pretix.settings import config
from urllib.parse import urlencode, urlparse

logger = logging.getLogger(__name__)

ORGANIZERS_GROUP_RE = re.compile(r"^meetup-organisers-([a-z]+)$")
ORGANISERS_GROUP_PREFIX = "meetup-organisers-"
TEAM_NAME_PREFIX = "Ansible Meetup Organisers - "
STAFF_TEAM_NAME = "Ansible Meetup Staff"
BOOTSTRAP_ADMIN_USERNAMES = ("gundalow",)
BOOTSTRAP_ORGANIZER_SLUG = "ansible-meetups"
BOOTSTRAP_TEMPLATE_SLUG = "ansible-meetup-template-v6"
RTBF_EMAIL_SUFFIX = "@anonymized.invalid"
NONCE_MAX_AGE_SECONDS = 600
MAX_SSO_PAYLOAD_LENGTH = 16384
DISCOURSE_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,60}$")
CHECKOUT_SSO_SETTING = "pretix_discourse_auth_require_checkout_sso"
CUSTOMER_EXTERNAL_ID_PREFIX = "forum:"


def forum_customer_identifier(external_id):
    """Namespace Forum IDs in Pretix to avoid collisions with other identity providers."""
    return f"{CUSTOMER_EXTERNAL_ID_PREFIX}{external_id}"


def checkout_sso_required(event):
    """Return whether Forum sign-in is required for public checkout at this event."""
    return event.settings.get(CHECKOUT_SSO_SETTING, as_type=bool, default=False)


def checkout_auth_session_key(organizer_id):
    """Return the private session key recording a completed Forum customer login."""
    return f"discourse_checkout_customer:{organizer_id}"


def checkout_auth_session_binding_key(organizer_id):
    """Return the session key binding Forum auth to this Pretix customer login."""
    return f"discourse_checkout_session_binding:{organizer_id}"


def has_forum_checkout_auth(request, event, customer=None):
    """Check the session marker and current Pretix customer for a Forum-authenticated session."""
    customer = customer or getattr(request, "customer", None)
    if not customer or not getattr(customer, "is_active", False):
        return False
    if getattr(customer, "organizer_id", None) != event.organizer_id:
        return False
    external_id = getattr(customer, "external_identifier", None)
    session_key = getattr(request.session, "session_key", None)
    return bool(
        external_id
        and session_key
        and request.session.get(checkout_auth_session_key(event.organizer_id))
        == external_id
        and request.session.get(checkout_auth_session_binding_key(event.organizer_id))
        == session_key
    )


@dataclass(frozen=True, slots=True)
class PluginSettings:
    """One validated snapshot of the plugin's Pretix configuration."""

    discourse_url: str
    discourse_secret: str
    api_key: str
    api_username: str
    organizer_slug: str
    api_timeout: int
    errors: tuple[str, ...]
    organizer_error: str | None

    @classmethod
    def load(cls) -> "PluginSettings":
        url = config.get("discourse_auth", "url", fallback="").strip()
        secret = config.get("discourse_auth", "sso_secret", fallback="")
        api_key = config.get("discourse_auth", "api_key", fallback="").strip()
        api_username = config.get(
            "discourse_auth", "api_username", fallback="system"
        ).strip()
        organizer_slug = config.get("discourse_auth", "organizer", fallback="").strip()
        errors: list[str] = []

        try:
            api_timeout = int(
                config.get("discourse_auth", "api_timeout", fallback="10")
            )
            if not 1 <= api_timeout <= 60:
                raise ValueError
        except ValueError:
            api_timeout = 10
            errors.append("discourse_auth.api_timeout must be an integer from 1 to 60")

        if not url:
            errors.append("discourse_auth.url is required")
        else:
            try:
                parsed = urlparse(url)
                port = parsed.port
                local_host = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
                valid_url = bool(
                    parsed.hostname
                    and parsed.username is None
                    and parsed.password is None
                    and not parsed.query
                    and not parsed.fragment
                    and (port is None or 1 <= port <= 65535)
                    and (
                        parsed.scheme == "https"
                        or (parsed.scheme == "http" and local_host)
                    )
                )
            except ValueError:
                valid_url = False
            if not valid_url:
                errors.append(
                    "discourse_auth.url must use HTTPS (HTTP is allowed only for localhost/loopback)"
                )

        if len(secret) < 32 or not secret.strip():
            errors.append("discourse_auth.sso_secret must be at least 32 characters")
        if not api_key:
            errors.append("discourse_auth.api_key is required for security enrichment")
        if not DISCOURSE_USERNAME_RE.fullmatch(api_username):
            errors.append(
                "discourse_auth.api_username must be a valid Discourse username"
            )

        organizer_error = None
        if organizer_slug and not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,188}[a-z0-9])?", organizer_slug
        ):
            organizer_error = (
                "discourse_auth.organizer must be a valid Pretix organizer slug"
            )
        return cls(
            discourse_url=url.rstrip("/"),
            discourse_secret=secret,
            api_key=api_key,
            api_username=api_username,
            organizer_slug=organizer_slug,
            api_timeout=api_timeout,
            errors=tuple(errors),
            organizer_error=organizer_error,
        )


SETTINGS = PluginSettings.load()
for config_error in SETTINGS.errors:
    logger.error(config_error)
if SETTINGS.organizer_error:
    logger.error(SETTINGS.organizer_error)


class DiscourseAuthBackend(BaseAuthBackend):
    identifier = "discourse"
    verbose_name = _("Log in with Discourse")

    @property
    def visible(self):
        return not SETTINGS.errors

    def authentication_url(self, request):
        if not self.visible:
            return None

        nonce = secrets.token_urlsafe(32)
        request.session["discourse_sso_nonce"] = nonce
        request.session["discourse_sso_nonce_created"] = time.time()

        return_url = request.build_absolute_uri(
            reverse("plugins:pretix_discourse_auth:return")
        )
        payload = f"nonce={nonce}&return_sso_url={return_url}&require_2fa=true"
        payload_b64 = base64.b64encode(payload.encode("utf-8")).decode("utf-8")
        sig = hmac.new(
            SETTINGS.discourse_secret.encode("utf-8"),
            payload_b64.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        query = urlencode({"sso": payload_b64, "sig": sig})
        return f"{SETTINGS.discourse_url}/session/sso_provider?{query}"

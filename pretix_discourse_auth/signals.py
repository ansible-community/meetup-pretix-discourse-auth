from django.dispatch import receiver
from django.http import HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _
from pretix.base.signals import api_event_settings_fields
from pretix.presale.checkoutflow import BaseCheckoutFlowStep
from pretix.presale.signals import checkout_flow_steps
from rest_framework import serializers
from urllib.parse import urlencode

from .backend import (
    CHECKOUT_SSO_SETTING,
    checkout_sso_required,
    has_forum_checkout_auth,
)


class DiscourseCheckoutStep(BaseCheckoutFlowStep):
    """Require a Forum-authenticated Pretix customer before the normal checkout steps."""

    identifier = "discourse_sso"
    label = _("Ansible Forum sign-in")
    icon = "user"
    priority = 40

    def is_applicable(self, request):
        return checkout_sso_required(self.event)

    def is_completed(self, request, warn=False):
        self.request = request
        customer = request.customer
        if not has_forum_checkout_auth(request, self.event, customer=customer):
            return False
        from pretix.presale.views.cart import cart_session

        cart = cart_session(request, create=False)
        if not cart or cart.get("customer") not in (None, customer.pk):
            return False

        cart["customer_mode"] = "login"
        cart["customer"] = customer.pk
        cart["customer_cart_tied_to_login"] = True
        request.session.modified = True
        return True

    def get(self, request):
        self.request = request
        if self.is_completed(request):
            return redirect(self.get_next_url(request))

        query = {
            "organizer": self.event.organizer.slug,
            "event": self.event.slug,
            "next": self.get_step_url(request),
        }
        resolver_match = getattr(request, "resolver_match", None)
        cart_namespace = (
            (resolver_match.kwargs or {}).get("cart_namespace")
            if resolver_match
            else None
        )
        if cart_namespace:
            query["cart_namespace"] = cart_namespace
        start_url = f"{reverse('plugins:pretix_discourse_auth:checkout_start')}?{urlencode(query)}"
        previous_url = self.get_prev_url(request)
        return HttpResponse(
            format_html(
                '<main class="container"><h1>{}</h1><p>{}</p>'
                '<p><a class="btn btn-primary btn-lg" href="{}"{}>{}</a></p>'
                '<p><a href="{}">{}</a></p></main>',
                _("Sign in with the Ansible Forum"),
                _(
                    "A Forum account is required to register. Your cart will be waiting when you return."
                ),
                start_url,
                format_html(' target="_top"') if cart_namespace else "",
                _("Continue to Forum sign-in"),
                previous_url,
                _("Go back"),
            )
        )


@receiver(checkout_flow_steps, dispatch_uid="pretix_discourse_auth_checkout_step")
def register_checkout_step(sender, **kwargs):
    return DiscourseCheckoutStep


@receiver(
    api_event_settings_fields, dispatch_uid="pretix_discourse_auth_event_settings"
)
def expose_event_settings(sender, **kwargs):
    return {CHECKOUT_SSO_SETTING: serializers.BooleanField(required=False)}

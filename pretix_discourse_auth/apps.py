from django.apps import AppConfig

from .backend import CHECKOUT_SSO_SETTING


class PluginApp(AppConfig):
    name = "pretix_discourse_auth"
    verbose_name = "Discourse Auth"

    class PretixPluginMeta:
        name = "Discourse Auth"
        author = "gundalow"
        description = "Discourse authentication backend for pretix"
        visible = True
        version = "1.1.5"
        category = "INTEGRATION"
        level = "event"

    def ready(self):
        from pretix.base.settings import settings_hierarkey

        settings_hierarkey.add_default(CHECKOUT_SSO_SETTING, False, bool)
        from . import signals  # noqa

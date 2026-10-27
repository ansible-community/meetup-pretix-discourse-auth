from django.urls import path

from pretix.api.urls import orga_router as api_orga_router

from . import views

api_orga_router.register(
    r"discourse/bootstrap-users",
    views.BootstrapUsersViewSet,
    basename="discourse-bootstrap-users",
)

urlpatterns = [
    path("_discourse/login/return/", views.return_view, name="return"),
    path("_discourse/checkout/start/", views.checkout_start, name="checkout_start"),
    path("_discourse/checkout/return/", views.checkout_return, name="checkout_return"),
]

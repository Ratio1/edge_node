from .discovery import _WebDiscoveryMixin
from .hardening import _WebHardeningMixin
from .api_exposure import _WebApiExposureMixin
from .injection import _WebInjectionMixin
from .app_detection import _WebAppDetectionMixin


class _WebTestsMixin(
  _WebDiscoveryMixin,
  _WebHardeningMixin,
  _WebApiExposureMixin,
  _WebInjectionMixin,
  _WebAppDetectionMixin,
):
  """Combined web tests mixin."""
  pass

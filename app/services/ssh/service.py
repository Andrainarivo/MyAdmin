from .base import SSHBaseService
from .inventory import SSHInventoryMixin
from .hardening import SSHHardeningMixin

class SSHService(SSHInventoryMixin, SSHHardeningMixin):
    """
    Service SSH unifié agrégeant les fonctionnalités d'inventaire et d'audit.
    """
    def __init__(self):
        super().__init__()
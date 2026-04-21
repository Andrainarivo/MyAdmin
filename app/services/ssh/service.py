from .base import SSHBaseService
from .inventory import SSHInventoryMixin
from .hardening import SSHHardeningMixin

class SSHService(SSHInventoryMixin, SSHHardeningMixin):
    """
    Service SSH unifié utilisant l'héritage multiple (Mixins).
    """
    def __init__(self):
        super().__init__()
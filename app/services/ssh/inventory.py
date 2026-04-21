import logging
from .base import SSHBaseService

class SSHInventoryMixin(SSHBaseService):
    """Gestion de l'inventaire système."""
    def get_inventory(self, client, username: str, hostname: str, os_type: str):
        try:
            if os_type == "windows":
                return {
                    'system_info': self.execute_whitelisted_command(client, username, hostname, "Get-ComputerInfo", os_type),
                    'packages': self.execute_whitelisted_command(client, username, hostname, "Get-Package", os_type)
                }
            
            pkg_cmd = "dpkg -l" if os_type == "debian" else "rpm -qa"
            return {
                'uname': self.execute_whitelisted_command(client, username, hostname, "uname -a", os_type),
                'os_release': self.execute_whitelisted_command(client, username, hostname, "cat /etc/os-release", os_type),
                'packages_count': len(self.execute_whitelisted_command(client, username, hostname, pkg_cmd, os_type).splitlines()),
                'active_services': self.execute_whitelisted_command(client, username, hostname, "systemctl list-units --type=service --state=running", os_type)
            }
        except Exception as e:
            return {'error': str(e)}
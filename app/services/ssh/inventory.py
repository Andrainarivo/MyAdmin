from sqlalchemy.orm import Session

from .base import SSHBaseService


class SSHInventoryMixin(SSHBaseService):
    """Gestion de la collecte d'inventaire système à distance."""
    def get_inventory(self, client, username: str, hostname: str, os_type: str, sudo_password: str = None, db: Session = None):
        try:
            if os_type == "windows":
                return {
                    'system_info': self.execute_whitelisted_command(client, username, hostname, "Get-ComputerInfo", os_type, sudo_password, db=db),
                    'packages': self.execute_whitelisted_command(client, username, hostname, "Get-Package", os_type, sudo_password, db=db)
                }
            
            pkg_cmd = "dpkg -l" if os_type == "debian" else "rpm -qa"
            return {
                'uname': self.execute_whitelisted_command(client, username, hostname, "uname -a", os_type, db=db),
                'os_release': self.execute_whitelisted_command(client, username, hostname, "cat /etc/os-release", os_type, db=db),
                'packages_count': len(self.execute_whitelisted_command(client, username, hostname, pkg_cmd, os_type, sudo_password=sudo_password, db=db).splitlines()),
                'active_services': self.execute_whitelisted_command(client, username, hostname, "systemctl list-units --type=service --state=running", os_type, sudo_password=sudo_password, db=db)
            }
        except Exception as e:
            return {'error': str(e)}
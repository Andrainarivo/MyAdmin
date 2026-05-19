from sqlalchemy.orm import Session

from .base import SSHBaseService


class SSHHardeningMixin(SSHBaseService):
    """Analyses et indicateurs de conformité de sécurité (Hardening)."""
    def get_hardening_status(self, client, username: str, hostname: str, os_type: str, sudo_password: str = None, db: Session = None):
        results = {}
        if os_type == "windows":
            results['firewall'] = self.execute_whitelisted_command(client, username, hostname, "netsh advfirewall show allprofiles", os_type, sudo_password, db=db)
            return results
            
        # Permissions sur le fichier Shadow
        out = self.execute_whitelisted_command(client, username, hostname, "ls -ld /etc/shadow", os_type, sudo_password, db=db)
        results['shadow'] = out
        results['shadow_ok'] = out.startswith("----------") or out.startswith("-rw-r-----")

        # Analyse des pare-feux actifs
        try:
            results['ufw'] = self.execute_whitelisted_command(client, username, hostname, "sudo ufw status", os_type, sudo_password, db=db)
        except Exception as e:
            results['ufw'] = f"Non configuré ou absent: {str(e)}"

        try:
            results['iptables'] = self.execute_whitelisted_command(client, username, hostname, "sudo iptables -L -n", os_type, sudo_password, db=db)
        except Exception as e:
            results['iptables'] = f"Erreur: {str(e)}"

        # Configuration du démon SSHd
        results['sshd'] = self.execute_whitelisted_command(
            client, username, hostname, 
            "sudo grep -E 'PermitRootLogin|PasswordAuthentication|ChallengeResponseAuthentication|UsePAM' /etc/ssh/sshd_config", 
            os_type, sudo_password, db=db
        )
        return results
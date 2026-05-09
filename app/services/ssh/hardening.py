from .base import SSHBaseService

class SSHHardeningMixin(SSHBaseService):
    """Vérifications de sécurité."""
    def get_hardening_status(self, client, username: str, hostname: str, os_type: str, sudo_password: str = None):
        results = {}
        if os_type == "windows":
            results['firewall'] = self.execute_whitelisted_command(client, username, hostname, "netsh advfirewall show allprofiles", os_type, sudo_password)
            return results
            
        # Permissions Shadow
        out = self.execute_whitelisted_command(client, username, hostname, "ls -ld /etc/shadow", os_type, sudo_password)
        results['shadow'] = out
        results['shadow_ok'] = out.startswith("----------") or out.startswith("-rw-r-----")

        # Firewall Check
        try:
            results['ufw'] = self.execute_whitelisted_command(client, username, hostname, "sudo ufw status", os_type, sudo_password)
        except Exception as e:
            results['ufw'] = f"Erreur ou non installé: {str(e)}"

        try:
            results['iptables'] = self.execute_whitelisted_command(client, username, hostname, "sudo iptables -L -n", os_type, sudo_password)
        except Exception as e:
            results['iptables'] = f"Erreur: {str(e)}"

        # SSH Config
        results['sshd'] = self.execute_whitelisted_command(client, username, hostname, "sudo grep -E 'PermitRootLogin|PasswordAuthentication|ChallengeResponseAuthentication|UsePAM' /etc/ssh/sshd_config", os_type, sudo_password)
        return results
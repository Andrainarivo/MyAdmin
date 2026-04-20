import os
import logging
import paramiko
from dotenv import load_dotenv
from contextlib import contextmanager

# Charger les variables d'environnement
load_dotenv()

# --- Configuration des logs ---
# Logger principal pour le service SSH
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Logger d'audit
audit_logger = logging.getLogger("audit_logger")
audit_logger.setLevel(logging.INFO)

# S'assurer que le répertoire des logs existe
log_dir = os.path.dirname(os.getenv("AUDIT_LOG_FILE", "./logs/audit.log"))
if not os.path.exists(log_dir):
    os.makedirs(log_dir)

# Handler pour le fichier d'audit
audit_handler = logging.FileHandler(os.getenv("AUDIT_LOG_FILE", "./logs/audit.log"))
audit_handler.setFormatter(logging.Formatter('%(asctime)s - %(user)s@%(host)s - %(action)s - %(message)s'))
audit_logger.addHandler(audit_handler)
audit_logger.propagate = False # Empêche les logs d'audit d'être envoyés au logger racine

class SSHService:
    """
    Service pour gérer les connexions et opérations SSH via Paramiko.
    """
    def __init__(self):
        self.private_key_path = os.getenv("SSH_PRIVATE_KEY_PATH")
        self.known_hosts_path = os.getenv("SSH_KNOWN_HOSTS_PATH")

        if not self.private_key_path or not os.path.exists(self.private_key_path):
            logger.error(f"Clé privée SSH non trouvée ou chemin invalide: {self.private_key_path}")
            raise ValueError("Chemin de la clé privée SSH invalide ou non spécifié dans .env")
        if not self.known_hosts_path or not os.path.exists(self.known_hosts_path):
            logger.warning(f"Fichier known_hosts non trouvé ou chemin invalide: {self.known_hosts_path}. "
                           "La vérification des hôtes sera stricte mais sans base de données existante.")

        self.private_key = self._load_private_key()

        # Whitelist de commandes autorisées pour éviter l'injection
        self.command_whitelist = [
            "uname -a",
            "dpkg -l", # Debian/Ubuntu
            "rpm -qa", # RHEL/CentOS
            "systemctl list-units --type=service --state=running",
            "ls -ld /etc/ssh/sshd_config",
            "sudo grep -E 'PermitRootLogin|PasswordAuthentication|ChallengeResponseAuthentication|UsePAM' /etc/ssh/sshd_config",
            "ls -ld /etc/shadow",
            "sudo ufw status",
            "sudo iptables -L -n",
            "sudo tail -n 20 /var/log/auth.log",
            "sudo journalctl -n 20 -u sshd",
            "cat /etc/os-release"
        ]

    def _load_private_key(self):
        """Charge la clé privée SSH (gère les clés chiffrées avec passphrase)."""
        passphrase = os.getenv("SSH_PRIVATE_KEY_PASSPHRASE")
        try:
            return paramiko.RSAKey.from_private_key_file(self.private_key_path, password=passphrase)
        except paramiko.SSHException as e:
            logger.error(f"Erreur lors du chargement de la clé privée SSH: {e}")
            raise

    @contextmanager
    def connect(self, hostname: str, username: str):
        """
        Établit une connexion SSH sécurisée et la gère via un contexte.
        Utilise l'authentification par clé et une politique de rejet stricte pour les hôtes inconnus.
        """
        client = paramiko.SSHClient()
        client.load_system_host_keys() # Charge les clés du système (~/.ssh/known_hosts)
        if self.known_hosts_path and os.path.exists(self.known_hosts_path):
            client.load_host_keys(self.known_hosts_path) # Charge les clés spécifiques à l'application

        # Interdire AutoAddPolicy en production
        client.set_missing_host_key_policy(paramiko.RejectPolicy)

        try:
            logger.info(f"Tentative de connexion SSH à {username}@{hostname}...")
            client.connect(
                hostname=hostname,
                username=username,
                pkey=self.private_key,
                timeout=10,
                allow_agent=False,
                look_for_keys=False
            )
            logger.info(f"Connexion SSH établie avec succès à {username}@{hostname}.")
            self._audit_log("SSH_CONNECT", username, hostname, result="SUCCESS")
            yield client
        except paramiko.AuthenticationException:
            self._audit_log("SSH_CONNECT", username, hostname, result="FAILURE", error="Authentication failed")
            logger.error(f"Échec de l'authentification pour {username}@{hostname}.")
            raise
        except paramiko.SSHException as e:
            self._audit_log("SSH_CONNECT", username, hostname, result="FAILURE", error=str(e))
            logger.error(f"Erreur SSH lors de la connexion à {hostname}: {e}")
            raise
        except Exception as e:
            self._audit_log("SSH_CONNECT", username, hostname, result="FAILURE", error=str(e))
            logger.error(f"Erreur inattendue lors de la connexion à {hostname}: {e}")
            raise
        finally:
            if client:
                client.close()
                logger.info(f"Connexion SSH fermée pour {username}@{hostname}.")

    def _execute_command(self, client: paramiko.SSHClient, command: str):
        """Exécute une commande sur l'hôte distant et retourne stdout/stderr."""
        # N'utiliser le PTY que si sudo est présent (nécessaire pour NOPASSWD dans certains cas)
        # et forcer le mode non-interactif pour éviter les "pagers" (less/more) qui bloquent.
        use_pty = "sudo" in command
        
        # On préfixe la commande pour désactiver les pagers système (systemd, etc.)
        full_command = f"export PAGER=cat; export SYSTEMD_PAGER=; {command}"
        
        stdin, stdout, stderr = client.exec_command(full_command, get_pty=use_pty)
        
        # Fermer stdin immédiatement car nous n'envoyons pas d'input interactif
        stdin.close()

        # Lecture des flux
        output = ""
        error = ""
        
        output = stdout.read().decode(errors='ignore').replace('\r', '').strip()
        # Si PTY est actif, stderr est redirigé dans stdout par Paramiko
        if not use_pty:
            error = stderr.read().decode(errors='ignore').strip()
            
        exit_status = stdout.channel.recv_exit_status()

        return output, error, exit_status

    def _is_command_whitelisted(self, command: str) -> bool:
        """Vérifie si la commande est dans la whitelist."""
        # Une vérification plus robuste pourrait impliquer une analyse de la commande
        # pour s'assurer qu'aucun argument malveillant n'est ajouté.
        # Pour l'instant, c'est une correspondance exacte.
        return command in self.command_whitelist

    def execute_whitelisted_command(self, client: paramiko.SSHClient, username: str, hostname: str, command: str):
        """
        Exécute une commande si elle est dans la whitelist.
        """
        if not self._is_command_whitelisted(command):
            self._audit_log("COMMAND_EXECUTION", username, hostname, command=command, result="REJECTED", error="Command not whitelisted")
            logger.warning(f"Tentative d'exécution d'une commande non whitelisted: {command} sur {hostname}")
            raise ValueError(f"Commande '{command}' non autorisée.")

        try:
            output, error, exit_status = self._execute_command(client, command)
            if exit_status == 0:
                self._audit_log("COMMAND_EXECUTION", username, hostname, command=command, result="SUCCESS")
                return output
            else:
                self._audit_log("COMMAND_EXECUTION", username, hostname, command=command, result="FAILURE", error=error)
                logger.error(f"Erreur lors de l'exécution de '{command}' sur {hostname}: {error}")
                raise Exception(f"Erreur d'exécution: {error}")
        except Exception as e:
            self._audit_log("COMMAND_EXECUTION", username, hostname, command=command, result="FAILURE", error=str(e))
            raise

    def get_hardening_status(self, client: paramiko.SSHClient, username: str, hostname: str):
        """
        Effectue des vérifications de hardening sur l'hôte distant.
        """
        results = {}
        try:
            # 1. Vérification de /etc/ssh/sshd_config permissions
            output = self.execute_whitelisted_command(client, username, hostname, "ls -ld /etc/ssh/sshd_config")
            results['sshd_config_permissions'] = output
            # Exemple de parsing: -rw-r--r-- 1 root root 3302 Mar 15 10:00 /etc/ssh/sshd_config
            if not output.startswith("-rw-------"): # Idéalement 600
                 results['sshd_config_permissions_check'] = "WARNING: Permissions trop permissives."
            else:
                 results['sshd_config_permissions_check'] = "OK: Permissions restreintes."

            # 2. Vérification de /etc/shadow permissions
            output = self.execute_whitelisted_command(client, username, hostname, "ls -ld /etc/shadow")
            results['shadow_permissions'] = output
            if not output.startswith("----------"): # Idéalement 000 ou 640 root:shadow
                results['shadow_permissions_check'] = "CRITICAL: Permissions trop permissives."
            else:
                results['shadow_permissions_check'] = "OK: Permissions restreintes."

            # 3. Vérification du statut du firewall (UFW/Iptables)
            # On exécute les deux indépendamment
            try:
                output = self.execute_whitelisted_command(client, username, hostname, "sudo ufw status")
                results['ufw_status'] = output
            except Exception as e:
                results['ufw_status'] = f"Erreur ou UFW non installé: {e}"

            try:
                output = self.execute_whitelisted_command(client, username, hostname, "sudo iptables -L -n")
                results['iptables_status'] = output
            except Exception as e:
                results['iptables_status'] = f"Erreur ou Iptables non accessible: {e}"

            # Analyse synthétique du firewall
            if "Status: active" in results.get('ufw_status', ''):
                results['firewall_status_check'] = "OK: UFW est actif et gère le filtrage."
            elif "Chain INPUT (policy DROP)" in results.get('iptables_status', '') or "Chain INPUT (policy REJECT)" in results.get('iptables_status', ''):
                results['firewall_status_check'] = "OK: Iptables semble configuré avec une politique restrictive."
            else:
                results['firewall_status_check'] = "WARNING: Aucun pare-feu actif ou politique par défaut trop permissive (ACCEPT)."

            # 4. Vérification de la configuration SSHD (PermitRootLogin, PasswordAuthentication)
            output = self.execute_whitelisted_command(client, username, hostname, "sudo grep -E 'PermitRootLogin|PasswordAuthentication|ChallengeResponseAuthentication|UsePAM' /etc/ssh/sshd_config")
            results['sshd_config_content'] = output
            if "PermitRootLogin yes" in output:
                results['sshd_root_login_check'] = "CRITICAL: Connexion root directe autorisée."
            elif "PasswordAuthentication yes" in output:
                results['sshd_password_auth_check'] = "WARNING: Authentification par mot de passe autorisée."
            else:
                results['sshd_config_hardening_check'] = "OK: Configuration SSHD semble durcie."

        except Exception as e:
            logger.error(f"Erreur lors de la récupération du statut de hardening: {e}")
            results['error'] = str(e)
        return results

    def get_inventory(self, client: paramiko.SSHClient, username: str, hostname: str):
        """
        Récupère des informations d'inventaire de base.
        """
        inventory = {}
        try:
            inventory['uname'] = self.execute_whitelisted_command(client, username, hostname, "uname -a")
            inventory['os_release'] = self.execute_whitelisted_command(client, username, hostname, "cat /etc/os-release")
            inventory['packages'] = self.execute_whitelisted_command(client, username, hostname, "dpkg -l")
            inventory['services'] = self.execute_whitelisted_command(client, username, hostname, "systemctl list-units --type=service --state=running")
        except Exception as e:
            logger.error(f"Erreur lors de la récupération de l'inventaire: {e}")
            inventory['error'] = str(e)
        return inventory

    def read_log(self, client: paramiko.SSHClient, username: str, hostname: str, log_path: str, lines: int = 20):
        """
        Lit les dernières lignes d'un fichier de log.
        """
        command = f"sudo tail -n {lines} {log_path}"
        if not self._is_command_whitelisted(command): # Une commande dynamique doit être gérée différemment
            logger.warning(f"Commande de lecture de log non whitelisted: {command}")
            raise ValueError(f"Commande '{command}' non autorisée pour la lecture de logs.")
        try:
            return self.execute_whitelisted_command(client, username, hostname, command)
        except Exception as e:
            logger.error(f"Erreur lors de la lecture du log {log_path}: {e}")
            raise

    def _audit_log(self, action: str, user: str, host: str, command: str = None, result: str = None, error: str = None):
        """
        Enregistre une action dans le logger d'audit.
        """
        extra = {'user': user, 'host': host, 'action': action}
        message = f"Action: {action}"
        if command:
            message += f", Command: '{command}'"
        if result:
            message += f", Result: {result}"
        if error:
            message += f", Error: {error}"
        audit_logger.info(message, extra=extra)

# Exemple d'utilisation (pour test local)
if __name__ == "__main__":
    # Assurez-vous que .env est configuré et que la clé SSH existe
    # Pour tester, vous pouvez créer un hôte local avec SSH (ex: un conteneur Docker ou une VM)
    # ou utiliser un hôte distant accessible via votre clé SSH.
    # Exemple: hostname = "localhost", username = "votre_utilisateur"
    # Assurez-vous que votre clé publique est dans ~/.ssh/authorized_keys de l'utilisateur distant.
    
    # Créer un dossier pour les logs si ce n'est pas déjà fait
    if not os.path.exists("./logs"):
        os.makedirs("./logs")

    ssh_service = SSHService()
    test_hostname = "10.42.0.50" # Remplacez par l'IP/hostname de votre cible
    test_username = "ragga" # Remplacez par l'utilisateur SSH sur la cible

    print(f"Tentative de scan de hardening sur {test_username}@{test_hostname}...")
    try:
        with ssh_service.connect(test_hostname, test_username) as client:
            hardening_status = ssh_service.get_hardening_status(client, test_username, test_hostname)
            print("\n--- Hardening Status ---")
            for key, value in hardening_status.items():
                print(f"{key}: {value}")

            print("\n--- Inventaire (uname) ---")
            inventory = ssh_service.get_inventory(client, test_username, test_hostname)
            print(f"Uname: {inventory.get('uname', 'N/A')}")

            print("\n--- Dernières lignes de /var/log/auth.log ---")
            auth_log = ssh_service.read_log(client, test_username, test_hostname, "/var/log/auth.log", lines=20)
            print(auth_log)

    except Exception as e:
        print(f"Une erreur est survenue: {e}")

    print("\nContenu du fichier d'audit:")
    with open(os.getenv("AUDIT_LOG_FILE", "./logs/audit.log"), "r") as f:
        print(f.read())
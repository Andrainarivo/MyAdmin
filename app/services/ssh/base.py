import os
import re
import time
import logging
import yaml

import paramiko
from contextlib import contextmanager
from dotenv import load_dotenv
from sqlalchemy.orm import Session

load_dotenv()
logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("audit_logger")


class SSHBaseService:
    """Logique de base résiliente pour les connexions SSH et la validation hybride."""
    def __init__(self):
        self.private_key_path = os.getenv("SSH_PRIVATE_KEY_PATH")
        self.known_hosts_path = os.getenv("SSH_KNOWN_HOSTS_PATH")
        # Permet de débrayer la vérification stricte lors des scans à la volée
        self.strict_host_key = os.getenv("SSH_STRICT_HOST_KEY_CHECKING", "False").lower() in ("true", "1", "yes")
        self.whitelist_dir = "app/whitelists"
        self.whitelists = self._load_all_whitelists()
        self.private_key = self._load_private_key()

    def _load_all_whitelists(self):
        """Charge toutes les whitelists disponibles dans le dossier dédié (YAML)."""
        whitelists = {}
        if not os.path.exists(self.whitelist_dir):
            os.makedirs(self.whitelist_dir, exist_ok=True)
            return {}
        try:
            for filename in os.listdir(self.whitelist_dir):
                if filename.endswith(".yaml"):
                    os_name = filename[:-5]
                    with open(os.path.join(self.whitelist_dir, filename), 'r') as f:
                        whitelists[os_name] = yaml.safe_load(f) or {}
            return whitelists
        except Exception as e:
            logger.error(f"Erreur lors du chargement des whitelists YAML: {e}")
            return {}

    def _load_private_key(self):
        """Charge la clé privée globale de manière résiliente sans bloquer le démarrage."""
        if not self.private_key_path or not os.path.exists(self.private_key_path):
            logger.warning("Aucun fichier de clé privée SSH valide trouvé. Mode mot de passe uniquement par défaut.")
            return None
            
        passphrase = os.getenv("SSH_PRIVATE_KEY_PASSPHRASE")
        try:
            return paramiko.RSAKey.from_private_key_file(self.private_key_path, password=passphrase)
        except Exception as e:
            logger.error(f"Erreur de chargement de la clé privée SSH: {e}")
            return None

    @contextmanager
    def connect(self, hostname: str, username: str, password: str = None, port: int = 22):
        client = paramiko.SSHClient()
        
        if self.known_hosts_path and os.path.exists(self.known_hosts_path):
            client.load_host_keys(self.known_hosts_path)
            
        if self.strict_host_key:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            # Recommandé pour éviter le blocage systématique lors de l'audit de nouvelles cibles
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
        try:
            client.connect(
                hostname=hostname, username=username, port=port,
                pkey=self.private_key if (self.private_key and not password) else None,
                password=password, timeout=10, allow_agent=False, look_for_keys=False
            )
            self._audit_log("SSH_CONNECT", username, hostname, result="SUCCESS")
            yield client
        finally:
            client.close()

    def _execute_command(self, client: paramiko.SSHClient, command: str, sudo_password: str = None):
        use_pty = "sudo" in command

        if "sudo" in command:
            if sudo_password and "sudo -S" not in command:
                command = command.replace("sudo", "sudo -S", 1)
            else:
                use_pty = False  

        full_command = f"export PAGER=cat; export SYSTEMD_PAGER=; export TERM=dumb; {command}"
        stdin, stdout, stderr = client.exec_command(full_command, get_pty=use_pty)
        
        if use_pty and sudo_password:
            time.sleep(0.1)
            stdin.write(sudo_password + "\n")
            stdin.flush()
        stdin.close()

        output_chunks = []
        start_time = time.time()
        exec_timeout = start_time + 60 

        while not stdout.channel.exit_status_ready():
            if stdout.channel.recv_ready():
                output_chunks.append(stdout.channel.recv(1024).decode(errors='ignore'))
            
            if (time.time() - start_time) > exec_timeout:
                stdout.channel.close()
                stderr.channel.close()
                raise TimeoutError("L'exécution de la commande a dépassé le délai imparti.")
            time.sleep(0.01)
        
        if stdout.channel.recv_ready():
            output_chunks.append(stdout.read().decode(errors='ignore'))
            
        output = "".join(output_chunks).replace('\r', '').strip()
        error = stderr.read().decode(errors='ignore').strip() if not use_pty else ""
        
        # Nettoyage des reliquats du prompt de mot de passe sudo
        output = re.sub(r'\[sudo\] password for [^:]+:\s*', '', output).strip()

        return output, error, stdout.channel.recv_exit_status()

    def execute_whitelisted_command(self, client: paramiko.SSHClient, username: str, hostname: str, command: str, os_type: str, sudo_password: str = None, db: Session = None):
        """Valide la commande par rapport aux patterns YAML statiques ET aux patterns MySQL dynamiques."""
        
        # 1. Extraction des règles personnalisées ajoutées en Base de Données
        db_patterns = []
        if db:
            try:
                from app.models.ssh_data import CommandWhitelist  # Évite les imports circulaires
                rules = db.query(CommandWhitelist).filter(CommandWhitelist.os_type == os_type).all()
                db_patterns = [r.regex_pattern for r in rules]
            except Exception as e:
                logger.error(f"Erreur lecture whitelist depuis la BDD: {e}")

        # 2. Extraction des règles statiques par défaut (fichiers YAML)
        yaml_whitelist = self.whitelists.get(os_type, {})
        yaml_patterns = list(yaml_whitelist.values())

        # Union des deux sources de confiance
        all_allowed_patterns = db_patterns + yaml_patterns

        # Validation par correspondance regex exacte
        if not any(re.fullmatch(pattern, command) for pattern in all_allowed_patterns):
            self._audit_log("COMMAND_REJECTION", username, hostname, command=command)
            raise ValueError(f"Commande non autorisée par la politique de sécurité: {command}")
        
        output, error, status = self._execute_command(client, command, sudo_password)
        
        if status != 0:
            self._audit_log("COMMAND_FAILURE", username, hostname, command=command, error=error)
            raise Exception(f"Erreur d'exécution (Code {status}): {error or output}")
        
        self._audit_log("COMMAND_SUCCESS", username, hostname, command=command)
        return output

    def _audit_log(self, action: str, user: str, host: str, **kwargs):
        msg = f"{action} - {user}@{host} - " + " - ".join([f"{k}: {v}" for k, v in kwargs.items()])
        audit_logger.info(msg, extra={'user': user, 'host': host, 'action': action})
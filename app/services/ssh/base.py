import os
import re
import time
import logging
import yaml
import paramiko
from contextlib import contextmanager
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("audit_logger")

class SSHBaseService:
    """Logique de base pour les connexions SSH et l'exécution de commandes."""
    def __init__(self):
        self.private_key_path = os.getenv("SSH_PRIVATE_KEY_PATH")
        self.known_hosts_path = os.getenv("SSH_KNOWN_HOSTS_PATH")
        self.whitelist_dir = "app/whitelists"
        self.whitelists = self._load_all_whitelists()
        self.private_key = self._load_private_key()

    def _load_all_whitelists(self):
        """Charge toutes les whitelists disponibles dans le dossier dédié."""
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
            logger.error(f"Erreur chargement whitelists: {e}")
            return {}

    def _load_private_key(self):
        passphrase = os.getenv("SSH_PRIVATE_KEY_PASSPHRASE")
        try:
            return paramiko.RSAKey.from_private_key_file(self.private_key_path, password=passphrase)
        except Exception as e:
            logger.error(f"Erreur chargement clé: {e}")
            raise

    @contextmanager
    def connect(self, hostname: str, username: str, password: str = None, port: int = 22):
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.RejectPolicy)
        try:
            client.connect(
                hostname=hostname, username=username, port=port,
                pkey=self.private_key if not password else None,
                password=password, timeout=10, allow_agent=False, look_for_keys=False
            )
            self._audit_log("SSH_CONNECT", username, hostname, result="SUCCESS")
            yield client
        finally:
            client.close()

    def _execute_command(self, client: paramiko.SSHClient, command: str, sudo_password: str = None):
        use_pty = "sudo" in command

        # Si la commande contient "sudo" mais pas "sudo -S", on ajoute "-S" pour pouvoir envoyer le mot de passe
        if "sudo" in command:
            if sudo_password and "sudo -S" not in command:
                command = command.replace("sudo", "sudo -S", 1)
            else:
                use_pty = False  # Si on n'a pas de mot de passe, on ne peut pas utiliser sudo -S, donc pas de PTY
            

        full_command = f"export PAGER=cat; export SYSTEMD_PAGER=; export TERM=dumb; {command}"
        stdin, stdout, stderr = client.exec_command(full_command, get_pty=use_pty)
        
        # Si on utilise un PTY pour sudo, on doit envoyer le mot de passe via stdin
        if use_pty and sudo_password:
            time.sleep(0.1)
            stdin.write(sudo_password + "\n")
            stdin.flush()
        stdin.close()

        output_chunks = []
        
        start_time = time.time()
        exec_timeout = start_time + 60  # Timeout global de 60 secondes pour l'exécution de la commande

        while not stdout.channel.exit_status_ready():
            if stdout.channel.recv_ready():
                output_chunks.append(stdout.channel.recv(1024).decode(errors='ignore'))
            
            if(time.time() - start_time) > exec_timeout:
                stdout.channel.close()
                stderr.channel.close()
                raise TimeoutError("L'exécution de la commande a dépassé le délai imparti.")

            time.sleep(0.01)
        
        if stdout.channel.recv_ready():
            output_chunks.append(stdout.read().decode(errors='ignore'))
        output = "".join(output_chunks).replace('\r', '').strip()
        error = stderr.read().decode(errors='ignore').strip() if not use_pty else ""
        
        # Nettoyage des prompts sudo du résultat
        output = re.sub(r'\[sudo\] password for [^:]+:\s*', '', output).strip()

        return output, error, stdout.channel.recv_exit_status()

    def execute_whitelisted_command(self, client: paramiko.SSHClient, username: str, hostname: str, command: str, os_type: str, sudo_password: str = None):
        # On utilise re.fullmatch pour s'assurer que toute la commande correspond au motif (sécurité)
        whitelist = self.whitelists.get(os_type, {})
        if not any(re.fullmatch(pattern, command) for pattern in whitelist.values()):
            self._audit_log("COMMAND_REJECTION", username, hostname, command=command)
            raise ValueError(f"Commande non autorisée: {command}")
        
        # Si la commande est dans la whitelist, on l'exécute
        output, error, status = self._execute_command(client, command, sudo_password)
        
        # On considère que toute sortie sur stderr est une erreur, même si le code de retour est 0     
        if status != 0:
            self._audit_log("COMMAND_FAILURE", username, hostname, command=command, error=error)
            raise Exception(f"Erreur ({status}): {error or output}")
        
        self._audit_log("COMMAND_SUCCESS", username, hostname, command=command)
        return output

    def _audit_log(self, action: str, user: str, host: str, **kwargs):
        msg = f"{action} - {user}@{host} - " + " - ".join([f"{k}: {v}" for k, v in kwargs.items()])
        audit_logger.info(msg, extra={'user': user, 'host': host, 'action': action})
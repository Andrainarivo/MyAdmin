import uuid

class SessionManager:
    """Stockage éphémère en RAM des sessions SSH actives."""
    def __init__(self):
        self._store = {}

    def save_credentials(self, data:dict) -> str:
        """Enregistre les données de connexion et retourne un token de session."""
        token = str(uuid.uuid4())
        self._store[token] = data
        return token

    def get_credentials(self, token: str) -> dict:
        """Récupère les données de connexion associées à un token."""
        return self._store.get(token)
    
    def remove_session(self, token: str):
        """Supprime une session du stockage."""
        if token in self._store:
            return self._store.pop(token, None)

session_manager = SessionManager()
"""Service d'authentification.

Trois responsabilités : amorcer le compte admin unique (une seule fois),
gérer le cycle de vie d'un token de session (login/logout), et résoudre
un token en utilisateur. Aucune dépendance à FastAPI ici — les routes
traduiront les exceptions ci-dessous en réponses HTTP.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from app.core.config import get_settings
from app.core.security import generate_session_token, hash_password, hash_token, verify_password
from app.models.session_token import SessionToken
from app.models.user import User
from app.repositories.session_token_repository import SessionTokenRepository
from app.repositories.user_repository import UserRepository

# Hash bidon utilisé uniquement pour uniformiser le temps de réponse du
# login quand l'utilisateur n'existe pas — évite qu'un attaquant déduise
# l'existence d'un compte via une mesure de timing (bcrypt.checkpw a un
# coût fixe, qu'il y ait ou non un vrai hash à comparer).
_DUMMY_HASH = hash_password("not-a-real-password-used-only-for-timing-safety")


class AuthError(Exception):
    """Identifiants invalides ou compte désactivé — volontairement peu
    précis : on ne dit jamais si c'est le username ou le password qui est
    en cause, ni si le compte existe."""


class AlreadyBootstrappedError(Exception):
    """Le compte admin unique existe déjà : pas de second compte possible."""


@dataclass(frozen=True)
class LoginResult:
    raw_token: str
    expires_at: datetime
    user: User


class AuthService:
    def __init__(self, user_repo: UserRepository, token_repo: SessionTokenRepository):
        self.user_repo = user_repo
        self.token_repo = token_repo

    def bootstrap_admin(self, username: str, email: str, password: str) -> User:
        """Crée le compte admin unique de cette instance.

        Ne fait AUCUNE vérification d'autorisation elle-même : c'est à la
        route /setup de refuser tout appel une fois qu'un compte existe
        (typiquement en appelant cette méthode et en laissant remonter
        AlreadyBootstrappedError en 409).
        """
        if self.user_repo.count() > 0:
            raise AlreadyBootstrappedError("Un compte administrateur existe déjà pour cette instance.")

        user = User(username=username, email=email, password_hash=hash_password(password))
        return self.user_repo.create(user)

    def login(self, username: str, password: str, ip_address: str | None = None) -> LoginResult:
        user = self.user_repo.get_by_username(username)

        if user is None:
            verify_password(password, _DUMMY_HASH)  # coût constant, cf. note plus haut
            raise AuthError("Identifiants invalides.")

        if not user.is_active:
            raise AuthError("Compte désactivé.")

        if not verify_password(password, user.password_hash):
            raise AuthError("Identifiants invalides.")

        raw_token, token_hash = generate_session_token()
        expires_at = datetime.utcnow() + timedelta(
            minutes=get_settings().session_token_expire_minutes
        )

        self.token_repo.create(
            SessionToken(
                user_id=user.id,
                token_hash=token_hash,
                ip_address=ip_address,
                expires_at=expires_at,
            )
        )

        return LoginResult(raw_token=raw_token, expires_at=expires_at, user=user)

    def logout(self, raw_token: str) -> None:
        """Révoque le token — toujours via son hash, jamais en clair.

        C'est précisément l'étape qui manquait dans le code d'origine :
        la comparaison s'y faisait sur le token brut, jamais sur son hash,
        donc aucune ligne ne correspondait jamais et la session restait
        valide jusqu'à expiration naturelle.
        """
        self.token_repo.revoke_by_hash(hash_token(raw_token))

    def resolve_user_from_token(self, raw_token: str) -> User | None:
        """Renvoie l'utilisateur d'un token valide (ni expiré, ni révoqué),
        ou None. Ne lève pas d'exception : à l'appelant (dépendance
        FastAPI, plus tard) de décider comment réagir à un token invalide.
        """
        session_token = self.token_repo.get_valid_by_hash(hash_token(raw_token))
        return session_token.user if session_token else None

    def change_password(self, user: User, current_password: str, new_password: str) -> None:
        """`user` doit déjà être suivi par la session SQLAlchemy de la
        requête en cours (chargé via get_current_user) : modifier
        `password_hash` suffit, get_db() commit le changement en fin de
        requête — pas besoin d'un appel explicite au repository ici."""
        if not verify_password(current_password, user.password_hash):
            raise AuthError("Mot de passe actuel incorrect.")
        user.password_hash = hash_password(new_password)
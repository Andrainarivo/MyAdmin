"""Interface en ligne de commande pour les tâches d'installation.

Ces commandes ne sont JAMAIS exposées via l'API HTTP — elles tournent
une fois, au moment du déploiement, appelées par le script d'install.

Usage :
    python3 -m app.cli create-admin --email admin@example.com
    python3 -m app.cli import-whitelists
"""
from __future__ import annotations

import argparse
import getpass
import sys

from app.db.session import SessionLocal
from app.models.managed_host import OSFamily
from app.models.whitelist_rule import CommandWhitelistRule
from app.repositories.session_token_repository import SessionTokenRepository
from app.repositories.user_repository import UserRepository
from app.repositories.whitelist_repository import WhitelistRepository
from app.services.auth_service import AlreadyBootstrappedError, AuthService
from app.services.ssh import whitelist


def create_admin(args: argparse.Namespace) -> None:
    """Crée le compte admin unique, nommé "admin". Refuse si un compte
    existe déjà — même règle que l'ancien POST /auth/setup, simplement
    appelée depuis la ligne de commande : il n'y a plus de route HTTP
    d'inscription."""
    password = args.password or getpass.getpass("Mot de passe admin : ")
    if not args.password:
        confirm = getpass.getpass("Confirme le mot de passe : ")
        if password != confirm:
            print("Erreur : les deux mots de passe ne correspondent pas.", file=sys.stderr)
            sys.exit(1)

    if len(password) < 12:
        print("Erreur : le mot de passe doit faire au moins 12 caractères.", file=sys.stderr)
        sys.exit(1)

    db = SessionLocal()
    try:
        auth_service = AuthService(UserRepository(db), SessionTokenRepository(db))
        try:
            user = auth_service.bootstrap_admin(
                username="admin", email=args.email, password=password
            )
        except AlreadyBootstrappedError as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            sys.exit(1)
        db.commit()
        print(f"Compte admin créé : {user.username} ({user.email}).")
        print("Le mot de passe peut être changé depuis l'app une fois connecté (PATCH /auth/password).")
    finally:
        db.close()


def import_whitelists(_args: argparse.Namespace) -> None:
    """Importe app/whitelists/<os>.yaml dans command_whitelist_rules.

    Idempotent en pratique : relancer l'import après un premier import
    créera des doublons si les règles existantes n'ont pas été
    supprimées — à exécuter une seule fois, normalement juste après la
    première migration.
    """
    db = SessionLocal()
    try:
        repo = WhitelistRepository(db)
        imported = 0
        for os_family in OSFamily:
            for name, pattern in whitelist.load_seed_rules(os_family).items():
                try:
                    whitelist.validate_pattern(pattern)
                except whitelist.UnsafeWhitelistPatternError as exc:
                    print(f"  ignoré ({os_family.value}/{name}) : {exc}", file=sys.stderr)
                    continue
                repo.create(
                    CommandWhitelistRule(
                        os_type=os_family, name=name, pattern=pattern, created_by=None
                    )
                )
                imported += 1
        db.commit()
        print(f"{imported} règle(s) importée(s) depuis {whitelist.STATIC_WHITELIST_DIR}.")
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="python3 -m app.cli")
    subparsers = parser.add_subparsers(dest="command", required=True)

    admin_parser = subparsers.add_parser("create-admin", help="Crée le compte admin unique.")
    admin_parser.add_argument(
        "--email", default="admin@localhost", help="Adresse email du compte admin."
    )
    admin_parser.add_argument(
        "--password", default=None, help="Mot de passe (sinon demandé de façon interactive)."
    )
    admin_parser.set_defaults(func=create_admin)

    wl_parser = subparsers.add_parser(
        "import-whitelists", help="Importe les whitelists YAML statiques dans la base."
    )
    wl_parser.set_defaults(func=import_whitelists)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
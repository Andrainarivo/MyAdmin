# MyAdmin — Documentation de conception

> Document vivant : mis à jour à chaque décision ou étape significative
> du projet. Sert de mémoire du "pourquoi", pas seulement du "quoi".

## 1. Vision du produit

MyAdmin est un outil d'administration système façon **Webmin** : un
administrateur télécharge/déploie **sa propre instance** (poste local ou
cloud) pour gérer ses serveurs Unix-like par SSH. Ce n'est pas un SaaS
multi-tenant — chaque instance appartient à un seul administrateur.

Une fois les fondations posées, priorité au **hardening** : audit de la
posture de sécurité des serveurs gérés (configuration SSH, pare-feu,
etc.), dans l'esprit du module `services/ssh/hardening.py` repéré dans
le projet d'origine.

## 2. Point de départ

Le projet a démarré comme un prototype FastAPI existant
(`github.com/Andrainarivo/MyAdmin`), audité puis entièrement repensé
plutôt que corrigé au fil de l'eau. Bugs et failles identifiés dans le
code d'origine (détail des corrections en section 5) :

- Logout inopérant (comparaison du token en clair au lieu de son hash)
- Dates de création figées (`default` évalué une seule fois à l'import)
- Timeout de commande jamais déclenché (comparaison durée/instant erronée)
- Whitelist de commandes en base jamais réellement câblée (`db=None`)
- Aucune whitelist d'hôtes : n'importe quel hostname joignable
- Cascade DELETE sur les logs d'audit (supprimer un compte effaçait son
  propre historique)
- CORS `allow_origins=["*"]` combiné à `allow_credentials=True`
- Pas de migrations (Alembic), pas de tests, schémas Pydantic dispersés
  entre un fichier central et des définitions en dur dans les routes

## 3. Décisions de conception validées

| # | Décision | Alternative écartée | Raison |
|---|----------|---------------------|--------|
| 1 | Whitelist stricte d'hôtes (`ManagedHost`) | N'importe quel hôte joignable | Empêche l'API de devenir un proxy SSH vers le réseau |
| 2 | Rôles utilisateurs simples, puis retirés | Table Role/Permission | Pas de besoin de granularité pour l'instant |
| 3 | Identité SSH de service unique | Identifiants fournis par l'utilisateur à chaque connexion | Rotation/révocation centralisées ; cohérent avec un outil d'admin façon bastion |
| 4 | MySQL | SQLite pour simplifier l'installation locale | Choisi malgré la friction d'installation, décision assumée |
| 5 | Compte admin unique, façon Webmin | Modèle multi-utilisateurs | Correspond au nouveau positionnement produit — la table `User` reste prête à réaccueillir des rôles si besoin plus tard |
| 6 | Compte admin créé par la CLI à l'installation (`python3 -m app.cli create-admin`) | Inscription via une route API publique | Pas de création de compte exposée sur le réseau ; le mot de passe se change ensuite dans l'app |
| 7 | Whitelist : base de données uniquement à l'exécution | Fusion YAML + BDD à chaque appel | Les YAML ne servent qu'à peupler la base une fois à l'install (`import-whitelists`) — toutes les règles, y compris les défauts, deviennent éditables/désactivables de façon uniforme |
| 8 | `id_like` (famille de distribution) plutôt que `os_type` (distribution exacte) | Une entrée par distribution | Une seule entrée "debian" couvre Debian, Ubuntu, Mint... — évite de dupliquer les règles de whitelist pour chaque dérivé |

## 4. Architecture

### 4.1 Couches

```
API (routers) → Services (logique métier) → Repositories (accès BDD) → Modèles + MySQL
```

Chaque couche ne parle qu'à celle immédiatement en dessous.
`services/ssh/` est lui-même découpé par responsabilité :
`connection.py` (ouverture SSH), `executor.py` (exécution + timeout),
`whitelist.py` (validation des commandes) — le fichier unique
`SSHBaseService` du projet d'origine mélangeait les trois, ce qui avait
notamment permis au bug de whitelist non câblée de passer inaperçu.

### 4.2 Modèle de données

```mermaid
erDiagram
  USER ||--o{ SESSION_TOKEN : owns
  USER |o--o{ MANAGED_HOST : registers
  USER |o--o{ COMMAND_WHITELIST_RULE : authors
  USER |o--o{ AUDIT_LOG : performs
  SESSION_TOKEN ||--o| SSH_SESSION : opens
  MANAGED_HOST ||--o{ SSH_SESSION : targets
  MANAGED_HOST |o--o{ AUDIT_LOG : concerns

  USER {
    int id PK
    string username UK
    string email UK
    string password_hash
    boolean is_active
    datetime created_at
  }
  SESSION_TOKEN {
    int id PK
    int user_id FK
    string token_hash UK
    string ip_address
    datetime expires_at
    datetime revoked_at
    datetime created_at
  }
  MANAGED_HOST {
    int id PK
    string hostname
    int port
    string id_like
    string label
    string remote_username
    boolean is_active
    int created_by FK
    datetime created_at
  }
  SSH_SESSION {
    int id PK
    int session_token_id FK
    int host_id FK
    datetime expires_at
    datetime created_at
  }
  COMMAND_WHITELIST_RULE {
    int id PK
    string id_like
    string name
    string pattern
    boolean is_active
    int created_by FK
    datetime created_at
  }
  AUDIT_LOG {
    int id PK
    int actor_user_id FK
    string actor_username_snapshot
    int host_id FK
    string action
    string command
    string status
    string output_preview
    datetime created_at
  }
```

`SSHSession` ne porte plus ni identifiants ni utilisateur cible : avec
l'identité de service (décision #3), il n'y a plus de secret par
session à stocker. `remote_username` est passé sur `ManagedHost` — c'est
une propriété de l'hôte, pas de la session.

### 4.3 Flux connexion + exécution de commande

```mermaid
sequenceDiagram
    actor U as Administrateur
    participant API as API /ssh
    participant SSH as SSHService
    participant DB as Base de donnees
    participant Srv as Serveur distant

    U->>API: POST /ssh/connect (host_id)
    API->>DB: Verifie le token de session
    API->>DB: Verifie que host_id est enregistre et actif
    alt Hote non autorise
        API-->>U: 404 Hote non autorise
    else Hote valide
        API->>SSH: open_connection(host) [identite de service]
        SSH->>Srv: Handshake SSH (cle de service, host key verifiee)
        Srv-->>SSH: Connexion etablie
        API->>DB: Enregistre la SSHSession (host_id, expiration)
        API-->>U: 200 Connexion etablie
    end

    U->>API: POST /ssh/execute-command (commande)
    API->>DB: Charge la SSHSession + regles whitelist (YAML + BDD)
    API->>SSH: is_command_whitelisted(commande, regles)
    alt Hors whitelist
        API->>DB: AuditLog action=COMMAND_REJECTED
        API-->>U: 403 Commande non autorisee
    else Autorisee
        SSH->>Srv: run_command (timeout reel)
        Srv-->>SSH: Resultat
        API->>DB: AuditLog action=COMMAND_SUCCESS
        API-->>U: 200 Resultat
    end
```

## 5. Bugs et failles corrigés — traçabilité

| Problème d'origine | Fichier corrigé | Correction |
|---|---|---|
| Logout compare le token en clair | `services/auth_service.py` | `logout()` hash le token avant révocation |
| `created_at` figé au chargement du module | `db/base.py` (`TimestampMixin`) | `server_default=func.now()`, généré par la BDD |
| Timeout jamais déclenché (`start_time + 60` comparé à une durée) | `services/ssh/executor.py` | Délai absolu via `time.monotonic()` |
| Whitelist BDD jamais câblée (`db=None` par défaut) | `services/ssh/whitelist.py` | `whitelist_repo` obligatoire, sans valeur par défaut |
| Aucune whitelist d'hôtes | `models/managed_host.py` | Table `ManagedHost`, connexion refusée si hôte absent/inactif |
| Cascade DELETE sur l'audit | `models/audit_log.py` | `ondelete="SET NULL"` + `actor_username_snapshot` |
| `del plain_password` (fausse sécurité) | — | Supprimé : plus de secret par session à effacer |
| `AutoAddPolicy` implicite / non spécifiée | `services/ssh/connection.py` | `RejectPolicy` explicite, échec fermé sur clé d'hôte inconnue |
| Mot de passe sudo envoyé en clair via stdin | `services/ssh/executor.py` | Supprimé ; NOPASSWD sudo scindé par commande recommandé côté serveur |
| Pattern de whitelist non validé à l'écriture | `services/ssh/whitelist.py` | `validate_pattern()` contre des chaînes d'injection connues |
| `allow_origins=["*"]` + `allow_credentials=True` | `main.py` | CORS refusé par défaut ; activé uniquement si `CORS_ALLOWED_ORIGINS` est explicitement configuré |

## 6. État d'avancement

**Fait**
- [x] `core/` — config (pydantic-settings), sécurité, logging
- [x] `db/` — base déclarative, session
- [x] `models/` — User, SessionToken, ManagedHost, SSHSession, CommandWhitelistRule, AuditLog
- [x] `repositories/` — un par entité
- [x] `services/auth_service.py`, `services/audit_service.py`, `services/host_service.py`
- [x] `services/ssh/connection.py`, `executor.py`, `whitelist.py`, `orchestrator.py`
- [x] `schemas/` — auth, host, ssh
- [x] `api/deps.py` + `api/v1/` (auth, hosts, ssh) + `main.py`
- [x] Configuration Alembic (`alembic.ini`, `alembic/env.py`)
- [x] `app/cli.py` — `create-admin`, `import-whitelists`
- [x] `scripts/setup_mysql.sh` — création base + utilisateur applicatif
- [x] `scripts/setup_ssh.sh` — génération de l'identité de service SSH
- [x] `app/whitelists/{debian,rhel,windows}.yaml` — règles de départ, validées contre `validate_pattern()`

**À faire**
- [ ] `services/ssh/inventory.py`, `services/ssh/hardening.py` — prochaine priorité produit
- [ ] Tests (`tests/unit`, `tests/integration`)
- [ ] Générer et appliquer la première migration (voir section 7)
- [ ] Script d'install complet (`.sh` de release) qui installe MariaDB si absent et orchestre les étapes ci-dessus — une fois l'app fonctionnellement complète

## 7. Installation

Pas de `requirements.txt` figé pour l'instant — installation via `pip`
directement, pour repartir des dernières versions compatibles à chaque
fois plutôt que de figer des numéros de version dans ce document. Un
fichier de dépendances verrouillées (`requirements.txt` ou
`pyproject.toml` + lock) redeviendra pertinent une fois l'API stabilisée.

```bash
python3 -m venv .venv
source .venv/bin/activate        # .venv\Scripts\activate sous Windows

# Framework web
pip install fastapi "uvicorn[standard]"

# Base de données
pip install sqlalchemy pymysql alembic

# Configuration et validation (Settings, EmailStr)
pip install pydantic pydantic-settings email-validator python-dotenv

# Sécurité et SSH — bcrypt est utilisé directement par core/security.py,
# on le déclare même si paramiko le tire aussi en dépendance transitive
pip install bcrypt paramiko

# Lecture des whitelists statiques (app/whitelists/*.yaml)
pip install pyyaml
```

`python-multipart` n'est pas nécessaire tant qu'aucune route n'utilise
`Form(...)` ou un upload de fichier — à ajouter le jour où ça change.

### Première installation, dans l'ordre

```bash
# 1. Dépendances Python
python3 -m venv .venv
source .venv/bin/activate

# 2. Base de données — crée la base et un utilisateur applicatif à
#    privilèges limités (jamais root dans DATABASE_URL)
./scripts/setup_mysql.sh
# -> copie la ligne DATABASE_URL affichée dans .env

# 3. Identité SSH de service — génère la paire de clés unique de l'app
./scripts/setup_ssh.sh
# -> copie les lignes SSH_PRIVATE_KEY_PATH / SSH_KNOWN_HOSTS_PATH
#    affichées dans .env, et note la clé publique quelque part : il
#    faudra la déposer dans authorized_keys sur chaque serveur géré

# 4. .env — copier .env.example en .env, compléter avec ce que les deux
#    scripts précédents ont affiché (+ SECRET_KEY)
cp .env.example .env

# 5. Schéma de base — première migration
alembic revision --autogenerate -m "schema initial"
alembic upgrade head

# 6. Compte admin unique (mot de passe demandé de façon interactive,
#    ou --password pour un déploiement non-interactif)
python3 -m app.cli create-admin --email admin@example.com

# 7. Commandes whitelistées par défaut (importées depuis
#    app/whitelists/*.yaml vers command_whitelist_rules)
python3 -m app.cli import-whitelists

# 8. Lancer l'app
uvicorn app.main:app --reload
```

`alembic/env.py` lit `DATABASE_URL` depuis `app.core.config`, pas depuis
`alembic.ini` — une seule source de vérité pour la chaîne de connexion.

Les scripts `setup_mysql.sh` et `setup_ssh.sh` supposent MySQL/MariaDB et
`ssh-keygen` déjà disponibles. Un futur script d'install complet (`.sh`
de release) se chargera aussi d'installer MariaDB si absent et
d'enchaîner automatiquement les étapes 2 à 7 — prévu une fois l'app
fonctionnellement complète (voir section 6).
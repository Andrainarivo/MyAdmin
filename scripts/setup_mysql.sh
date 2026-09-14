#!/usr/bin/env bash
# Prépare la base de données pour MyAdmin : crée la base et un
# utilisateur applicatif dédié, avec des privilèges limités à CETTE
# base uniquement (jamais *.* — l'utilisateur applicatif ne doit
# jamais pouvoir toucher aux autres bases du serveur, ni s'octroyer
# de droits supplémentaires : pas de WITH GRANT OPTION).
#
# Suppose que MySQL ou MariaDB est déjà installé et démarré. L'étape
# "installer MariaDB si absent" viendra avec le futur script d'install
# complet — celui-ci se concentre sur la préparation de la base.
#
# Usage :
#   ./scripts/setup_mysql.sh
#
# Variables d'environnement (toutes optionnelles) :
#   MYADMIN_DB_NAME       nom de la base            (défaut: myadmin_db)
#   MYADMIN_DB_USER       utilisateur applicatif     (défaut: myadmin_user)
#   MYADMIN_DB_PASSWORD   mot de passe applicatif    (défaut: généré aléatoirement)
#   MYSQL_ROOT_USER       compte admin MySQL         (défaut: root, utilisé seulement en auth "password")
#   MYSQL_HOST            hôte MySQL                 (défaut: localhost)
#   MYSQL_ROOT_AUTH        socket|password           (défaut: socket en local, password sinon)

set -euo pipefail

DB_NAME="${MYADMIN_DB_NAME:-myadmin_db}"
DB_USER="${MYADMIN_DB_USER:-myadmin_user}"
DB_HOST="${MYSQL_HOST:-localhost}"
ROOT_USER="${MYSQL_ROOT_USER:-root}"

if ! command -v mysql &> /dev/null; then
    echo "Erreur : la commande 'mysql' est introuvable." >&2
    echo "Installe MariaDB ou MySQL Server avant de relancer ce script :" >&2
    echo "  Debian/Ubuntu : sudo apt install mariadb-server" >&2
    echo "  RHEL/Fedora   : sudo dnf install mariadb-server" >&2
    exit 1
fi

# Sur une install Debian/Ubuntu fraîche, root@localhost s'authentifie
# par défaut via le plugin unix_socket : pas de mot de passe MySQL
# propre, c'est l'utilisateur Unix qui fait foi — d'où `sudo mysql`
# plutôt que `mysql -u root -p`, qui échouerait (Access denied). Cette
# auth n'a de sens que pour une connexion locale ; sur un hôte distant
# ou un compte root avec un vrai mot de passe MySQL configuré (ex:
# après mysql_secure_installation), on bascule sur l'auth par mot de
# passe. Positionner MYSQL_ROOT_AUTH=socket|password force l'un ou l'autre.
if [[ "${DB_HOST}" == "localhost" || "${DB_HOST}" == "127.0.0.1" ]]; then
    ROOT_AUTH="${MYSQL_ROOT_AUTH:-socket}"
else
    ROOT_AUTH="${MYSQL_ROOT_AUTH:-password}"
fi

if [[ "${ROOT_AUTH}" == "socket" ]]; then
    if [[ "${EUID}" -eq 0 ]]; then
        ROOT_CMD=(mysql)
        echo "Connexion root via mysql (déjà root, authentification unix_socket)."
    else
        ROOT_CMD=(sudo mysql)
        echo "Connexion root via sudo mysql (authentification unix_socket)."
    fi
else
    ROOT_CMD=(mysql -h "${DB_HOST}" -u "${ROOT_USER}" -p)
    echo "Connexion root via mysql -u ${ROOT_USER} -p (mot de passe MySQL demandé ci-dessous)."
fi

if [[ -z "${MYADMIN_DB_PASSWORD:-}" ]]; then
    # hex uniquement : sûr tel quel dans une chaîne SQL ET dans l'URL
    # DATABASE_URL, pas de caractère à encoder (contrairement à base64,
    # qui peut produire des '+', '/' ou '=').
    DB_PASSWORD="$(openssl rand -hex 24)"
    echo "Aucun MYADMIN_DB_PASSWORD fourni : mot de passe généré aléatoirement."
else
    DB_PASSWORD="${MYADMIN_DB_PASSWORD}"
fi

echo "Préparation de la base '${DB_NAME}' et de l'utilisateur '${DB_USER}'@'${DB_HOST}'..."

"${ROOT_CMD[@]}" <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\`
    CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS '${DB_USER}'@'${DB_HOST}' IDENTIFIED BY '${DB_PASSWORD}';

GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'${DB_HOST}';

FLUSH PRIVILEGES;
SQL

echo
echo "Base de données prête. Ajoute ceci à ton .env :"
echo
echo "DATABASE_URL=mysql+pymysql://${DB_USER}:${DB_PASSWORD}@${DB_HOST}:3306/${DB_NAME}"
echo
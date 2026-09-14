#!/usr/bin/env bash
# Génère l'identité de service SSH de MyAdmin : une seule paire de clés
# pour toute l'application (voir README.md, décision de conception #3).
#
# La clé PUBLIQUE devra être copiée dans le ~/.ssh/authorized_keys du
# compte de service (remote_username) sur CHAQUE serveur à administrer
# — ce script ne le fait pas lui-même, il n'a connaissance d'aucun hôte
# à ce stade. Ça reste une étape manuelle par serveur, volontairement :
# c'est le moment où l'admin décide explicitement quels serveurs font
# confiance à MyAdmin.
#
# Usage :
#   ./scripts/setup_ssh.sh [dossier_de_destination]
#
# Variable d'environnement :
#   MYADMIN_SSH_DIR   dossier de destination (défaut: ./ssh)

set -euo pipefail

SSH_DIR="${1:-${MYADMIN_SSH_DIR:-./.ssh}}"
KEY_PATH="${SSH_DIR}/id_ed25519_myadmin"
KNOWN_HOSTS_PATH="${SSH_DIR}/known_hosts"

mkdir -p "${SSH_DIR}"
chmod 700 "${SSH_DIR}"

if [[ -f "${KEY_PATH}" ]]; then
    echo "Une clé existe déjà : ${KEY_PATH} — rien à faire." >&2
    echo "Pour en régénérer une, supprime-la d'abord (et retire l'ancienne" >&2
    echo "clé publique des authorized_keys de chaque serveur géré)." >&2
    exit 1
fi

echo "Génération de la clé de service (ed25519)..."
# -N "" : pas de passphrase, pour un démarrage non interactif du
# service (systemd, conteneur...). Pour en ajouter une, relancer
# `ssh-keygen -p -f ${KEY_PATH}` et renseigner SSH_PRIVATE_KEY_PASSPHRASE
# dans .env en conséquence.
ssh-keygen -t ed25519 -f "${KEY_PATH}" -C "myadmin-service" -N ""

chmod 600 "${KEY_PATH}"
chmod 644 "${KEY_PATH}.pub"

touch "${KNOWN_HOSTS_PATH}"
chmod 644 "${KNOWN_HOSTS_PATH}"

ABS_KEY_PATH="$(cd "${SSH_DIR}" && pwd)/id_ed25519_myadmin"
ABS_KNOWN_HOSTS_PATH="$(cd "${SSH_DIR}" && pwd)/known_hosts"

echo
echo "Clé de service générée : ${ABS_KEY_PATH}"
echo
echo "Ajoute ceci à ton .env :"
echo
echo "SSH_PRIVATE_KEY_PATH=${ABS_KEY_PATH}"
echo "SSH_KNOWN_HOSTS_PATH=${ABS_KNOWN_HOSTS_PATH}"
echo "SSH_PRIVATE_KEY_PASSPHRASE="
echo
echo "Clé PUBLIQUE à ajouter au ~/.ssh/authorized_keys du compte de"
echo "service (remote_username) sur CHAQUE serveur à administrer :"
echo
cat "${KEY_PATH}.pub"
echo
echo "Une fois un hôte enregistré (POST /api/v1/hosts), ajoute sa clé à"
echo "known_hosts — la connexion sera refusée tant que ce n'est pas fait"
echo "(RejectPolicy, voir services/ssh/connection.py) :"
echo
echo "  ssh-keyscan -H <hostname> >> ${ABS_KNOWN_HOSTS_PATH}"
echo
echo "IMPORTANT : vérifie l'empreinte affichée par ssh-keyscan (via la"
echo "console de ton hébergeur, ou tout autre canal hors bande) avant de"
echo "faire confiance à cette clé — ssh-keyscan récupère la clé"
echo "présentée sans jamais la vérifier lui-même."
echo
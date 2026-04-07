# RSA Handshake Asymétrique

## Installation et démarrage

### Prérequis
- Docker Desktop pour Windows
- WSL2 activé (recommandé)

### Démarrer le projet

\\\powershell
# Démarrer les services
.\quick-start.ps1

# Lancer le client
docker-compose run --rm rsa-client-demo

# Voir les logs
docker-compose logs -f

# Arrêter
docker-compose down
\\\

## Architecture

- **RSA 2048 bits** pour l'échange de clés
- **AES-256-GCM** pour le chiffrement des messages
- **Padding OAEP** pour RSA
- Sessions avec timeout de 1 heure

## Tests

\\\powershell
# Tester avec curl (si installé)
curl http://localhost:5000/public-key
curl http://localhost:5000/health

# Tests Python
docker exec rsa-server python -c "import requests; print(requests.get('http://localhost:5000/health').json())"
\\\

## Capture Wireshark

Pour capturer le trafic chiffré:

1. Lancer Wireshark
2. Sélectionner l'interface réseau (vEthernet (WSL) ou Ethernet)
3. Filtrer: 	cp.port == 5000
4. Observer que les corps des messages sont illisibles

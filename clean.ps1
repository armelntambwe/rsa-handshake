Write-Host "🧹 Nettoyage du projet..." -ForegroundColor Yellow
docker-compose down -v
docker rmi rsa-handshake_rsa-server rsa-handshake_rsa-client-demo 2>
Remove-Item -Path "keys/*" -Force -ErrorAction SilentlyContinue
Remove-Item -Path "logs/*" -Force -ErrorAction SilentlyContinue
Write-Host "✅ Nettoyage terminé" -ForegroundColor Green

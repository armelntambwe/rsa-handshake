Write-Host "🔐 Démarrage du serveur RSA..." -ForegroundColor Green
docker-compose up -d --build
Write-Host "⏳ Attente du démarrage..." -ForegroundColor Yellow
Start-Sleep -Seconds 5
Write-Host "✅ Serveur démarré sur http://localhost:5000" -ForegroundColor Green
Write-Host ""
Write-Host "📊 Health check:" -ForegroundColor Cyan
try {
     = Invoke-WebRequest -Uri "http://localhost:5000/health" -UseBasicParsing
    .Content | ConvertFrom-Json | ConvertTo-Json
} catch {
    Write-Host "Le serveur n'est pas encore prêt..." -ForegroundColor Yellow
}
Write-Host ""
Write-Host "🎮 Pour lancer le client: docker-compose run --rm rsa-client-demo" -ForegroundColor Cyan
Write-Host "📝 Pour voir les logs: docker-compose logs -f" -ForegroundColor Cyan
Write-Host "🛑 Pour arrêter: docker-compose down" -ForegroundColor Cyan

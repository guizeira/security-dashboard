# Security Dashboard

## Ao terminar uma mudança

Autorização permanente: com a mudança pronta e testada, publique sem perguntar.

1. Rode `go vet ./...`, `go test ./...` e `node --check` nos arquivos JS alterados. Se algo falhar, não publique.
2. Atualize a versão no rodapé de `templates/index.html` e, se mudou CSS ou JS, o `?v=` dos arquivos estáticos.
3. Faça o commit na `main` (`vX.Y: descrição` em português, sem acentos no título) e `git push origin main`. Nunca use force push.
4. Guarde a imagem atual para rollback e recrie só este contêiner:

   ```bash
   docker tag "$(docker inspect security-dashboard --format '{{.Image}}')" prod-security-dashboard:rollback
   cd /root/prod
   docker compose build security-dashboard && docker compose up -d --no-deps security-dashboard
   ```

   Só reiniciar o contêiner não basta: o código fica dentro da imagem.
5. Confirme que o contêiner está `healthy` e que https://security.gfonseca.site mostra a versão nova. Se não, volte para a imagem de rollback e avise.

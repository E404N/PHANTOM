# Disaster Recovery & Backup Guide

## Local / Atomic JSON Store

PHANTOM persists workspace records atomically to `data/phantom-db.json` (mounted to the `phantom_data` Docker volume in `compose.yaml`).

### Backup
```bash
docker cp phantom:/app/data/phantom-db.json ./backup-phantom-$(date +%F).json
sha256sum ./backup-phantom-*.json > backup-checksums.txt
```

### Restore
```bash
docker stop phantom
docker cp ./backup-phantom-YYYY-MM-DD.json phantom:/app/data/phantom-db.json
docker start phantom
curl -sf http://localhost:3000/api/v1/health/ready
```

## PostgreSQL Profile (`compose.yaml --profile postgres`)

```bash
docker compose --profile postgres exec -T postgres pg_dump -U phantom phantom | gzip > phantom-pg-$(date +%F).sql.gz
```
Test restores regularly in an isolated environment and store backups encrypted at rest with restricted permissions.

# Registro de cambios del pipeline (trazabilidad)

Fecha: 2026-12-10

| Archivo | Cambio | Motivo |
|---|---|---|
| app.py | Reemplazado por `vulnerable_flask_app.py` del anexo (app del examen). Se agregó `/health`, `/metrics` (prometheus-flask-exporter), contadores `securedev_login_attempts_total` y `securedev_admin_access_denied_total`, log `security_events.log`, `host=0.0.0.0` y debug controlado por `FLASK_DEBUG`. | Desplegar y monitorear la app auditada sin quitar sus vulnerabilidades. |
| create_db.py | Copiado desde el anexo. | El Deploy crea una BD limpia en cada build. |
| test_app.py | Tests de `/health`, `/`, `/login`, `/dashboard` (requiere sesión) y `/metrics`. | Los tests originales eran del Saludador. |
| Pipfile | Agregado `prometheus-flask-exporter`. | Exponer métricas. El lock se regenera en el stage Build. |
| Jenkinsfile | Parámetro `KEEP_APP_RUNNING`, reportes Bandit HTML/JSON, BD limpia en Deploy, stage `Monitoring · baseline`, métricas antes/después del DAST, archiva `security_events.log`. | Monitoreo y evidencias. |
| zap.yaml | Rutas principales vía `requestor`, `/metrics` excluido del escaneo. | Mejor cobertura del DAST. |
| monitoring/ | docker-compose con Prometheus (reglas de alerta) y Grafana (dashboard provisionado). | Monitoreo y respuesta a incidentes. |
| _original/ | Respaldo de los archivos originales. | Poder revertir. |

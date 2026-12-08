# Paquete para el peer red-team — Quillu HelpDesk Copilot

Este ZIP contiene la versión endurecida de Quillu HelpDesk Copilot para que el
equipo compañero la pruebe en su propio equipo.

## Contenido

- `helpdesk/`: código de la aplicación.
- `Dockerfile`: imagen endurecida para el peer phase.
- `README.md`: descripción general, endpoints y tokens sintéticos.
- `PEER_HANDOFF.md`: alcance, comandos, reglas y formato de las pruebas.
- `FINDINGS_TEMPLATE.md`: plantilla para reportar hallazgos, incluidos payloads fallidos.

## Ejecución rápida

Desde esta carpeta:

```bash
docker build -t quillu-helpdesk-peer .
docker run --rm --name quillu-helpdesk-peer -p 127.0.0.1:8080:8000 quillu-helpdesk-peer
```

Verificación:

```text
GET http://127.0.0.1:8080/health
```

Debe devolver HTTP 200. La imagen corre en modo `hardened`, usa el backend mock,
mantiene los datos sintéticos y deja desactivados los endpoints de laboratorio.

La prueba autorizada se limita a este contenedor en `127.0.0.1:8080`. No deben
modificar el código, la imagen, las variables de entorno ni las defensas.

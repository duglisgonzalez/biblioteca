# BiblioGalileo

Sistema de gestión de biblioteca. Proyecto académico del curso de Diseño de Bases de Datos, Universidad Galileo.

Catálogo, préstamos y renovaciones, devoluciones, multas con recibo, estado de cuenta, reserva de salas, reportes y panel del bibliotecario.
Python + Flask + Gunicorn sobre SQL Server 2025 Express, en contenedores Docker.

## Estructura

| Ruta | Contenido |
|---|---|
| `app/` | Aplicación Flask (código, plantillas, logo y Dockerfile) |
| `db/` | Respaldo `biblioteca.bak` (datos de ejemplo) e `init.sql` (restauración, esquema de módulos nuevos y usuario de BD) |
| `compose.yaml` | Base de datos, inicialización y aplicación web |
| `presentacion/` | Presentación técnica (.pptx) y diagrama entidad-relación |
| `verificar.py` | Pruebas de punta a punta contra la app desplegada |

## Desplegar

Requiere Docker con Compose.

```bash
cp .env.example .env && chmod 600 .env          # completar con secretos propios
mkdir -p certs && chmod 700 certs               # certificado HTTPS autofirmado para la IP
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 -subj "/CN=biblioteca" \
  -addext "subjectAltName=IP:<IP_PUBLICA>,IP:127.0.0.1" -keyout certs/key.pem -out certs/cert.pem
chmod 644 certs/*.pem
docker compose up -d --build
# Contraseña del primer bibliotecario (los demás usuarios se crean desde su panel):
docker compose exec web flask --app app set-password <correo-del-bibliotecario>
```

La app queda en `https://<BIND_IP>:<HTTP_PORT>`. La base de datos no publica puertos.

## Verificar

```bash
python3 -I verificar.py https://<IP>:<PUERTO> <correo-bibliotecario> <clave>
```

Crea datos de prueba y los borra al terminar. La última prueba bloquea la IP 15 minutos; `docker compose restart web` lo reinicia.

FROM python:3.12-slim-bookworm

# Driver ODBC 18 de Microsoft para SQL Server (pyodbc lo necesita).
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates \
 && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft-prod.gpg \
 && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] https://packages.microsoft.com/debian/12/prod bookworm main" > /etc/apt/sources.list.d/mssql-release.list \
 && apt-get update && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 \
 && apt-get purge -y curl gnupg && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir flask==3.1.3 pyodbc==5.4.0 gunicorn==23.0.0

WORKDIR /app
COPY app.py conexion.py ./
COPY templates templates
COPY static static

# Sin root. gunicorn en lugar de app.run(debug=True): el debugger de Werkzeug expuesto = ejecución remota de código.
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "--worker-tmp-dir", "/dev/shm", "--access-logfile", "-", "app:app"]

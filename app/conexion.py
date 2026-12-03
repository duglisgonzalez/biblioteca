import os
import pyodbc

def obtener_conexion():
    try:
        # En contenedor la cadena llega por DB_CONN; sin ella, se usa la conexión local original (Windows).
        conexion = pyodbc.connect(os.environ.get("DB_CONN") or
            "DRIVER={ODBC Driver 17 for SQL Server};"
            "SERVER=.\\SQLEXPRESS;"            # Cambia si tu servidor tiene instancia (ej. localhost\SQLEXPRESS)
            "DATABASE=Biblioteca;"       # Reemplaza con el nombre EXACTO de tu base de datos
            "Trusted_Connection=yes;"
        )
        return conexion
    except Exception as e:
        print(f"Error al conectar: {e}")
        return None

# Código de prueba rápida
if __name__ == '__main__':
    conn = obtener_conexion()
    if conn:
        print("¡Conexión exitosa a SQL Server!")
        conn.close()
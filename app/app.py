import os
import hmac
import secrets
import time
from collections import defaultdict
from datetime import datetime, date, timedelta

import click
import pyodbc
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from conexion import obtener_conexion

app = Flask(__name__)
# La clave del código fuente es pública: en contenedor se inyecta SECRET_KEY (si no, cualquiera falsifica sesiones).
app.secret_key = os.environ.get('SECRET_KEY') or 'clave_secreta_bibliogalileo'
app.config.update(
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_NAME='biblioteca_session',  # la IP la comparten otros servicios: evita chocar con su cookie "session"
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE') == '1',  # 1 en contenedor (HTTPS); local por HTTP queda en 0
    MAX_CONTENT_LENGTH=64 * 1024,  # los formularios son pequeños: corta cuerpos gigantes antes de leerlos (413)
)

MONTO_MULTA_DIARIA = 5.0
MONTO_MULTA_MAXIMA = 100.0
CLAVE_MIN = 10
BLOQUES_SALA = (7, 9, 11, 13, 15, 17)  # hora de inicio de cada bloque de 2 h (igual al CHECK de ReservasSala)
DIAS_ANTICIPACION_SALA = 14
MAX_RESERVAS_ACTIVAS = 2
HASH_FALSO = generate_password_hash(secrets.token_hex(16))  # iguala el tiempo de respuesta cuando el correo no existe

# ---------------------------------------------------------
# 0. SEGURIDAD TRANSVERSAL: CSRF, CABECERAS, LÍMITE DE INTENTOS
# ---------------------------------------------------------
@app.before_request
def verificar_csrf():
    if request.method == 'POST':
        token = session.get('csrf')
        if not token or not hmac.compare_digest(token.encode(), request.form.get('csrf', '').encode()):
            abort(400)

@app.context_processor
def inyectar_csrf():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(32)
    return {'csrf_token': session['csrf']}

@app.after_request
def cabeceras_seguridad(resp):
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'same-origin'
    return resp

# ponytail: contador en memoria por worker (2 workers → hasta ~10 intentos/15 min por IP). Redis si se escala a más réplicas.
FALLOS_LOGIN = defaultdict(list)

def login_bloqueado(ip):
    ahora = time.time()
    if len(FALLOS_LOGIN) > 10000:
        FALLOS_LOGIN.clear()
    FALLOS_LOGIN[ip] = [t for t in FALLOS_LOGIN[ip] if ahora - t < 900]
    return len(FALLOS_LOGIN[ip]) >= 5

@app.cli.command('set-password')
@click.argument('correo')
@click.password_option('--clave')
def set_password(correo, clave):
    """Asigna contraseña a un miembro por correo (arranque del primer bibliotecario)."""
    if len(clave) < CLAVE_MIN:
        raise click.ClickException(f'La contraseña debe tener al menos {CLAVE_MIN} caracteres.')
    conexion = obtener_conexion()
    n = conexion.execute("UPDATE dbo.Miembros SET password_hash = ? WHERE correo = ?",
                         (generate_password_hash(clave), correo)).rowcount
    conexion.commit()
    conexion.close()
    if not n:
        raise click.ClickException('Correo no encontrado.')
    click.echo('Contraseña asignada.')

def obtener_reglas_rol(cursor, rol):
    """Devuelve (max_libros, dias_prestamo) desde el catálogo dbo.TiposCliente."""
    cursor.execute("SELECT max_libros, dias_prestamo FROM dbo.TiposCliente WHERE tipo = ?", (rol,))
    fila = cursor.fetchone()
    return (fila[0], fila[1]) if fila else (3, 7)

def tiene_bloqueo(cursor, id_miembro):
    """Morosidad: préstamos vencidos sin devolver o multas sin pagar bloquean préstamos, renovaciones y reservas."""
    cursor.execute("""
        SELECT (SELECT COUNT(*) FROM dbo.Prestamos
                WHERE id_miembro = ? AND estado != 'Devuelto'
                  AND (estado = 'Atrasado' OR fecha_limite_devolucion < CAST(GETDATE() AS DATE)))
             + (SELECT COUNT(*) FROM dbo.Multas M INNER JOIN dbo.Prestamos P ON P.id_prestamo = M.id_prestamo
                WHERE P.id_miembro = ? AND M.fecha_pago IS NULL)
    """, (id_miembro, id_miembro))
    return cursor.fetchone()[0] > 0

def calcular_multa(dias_retraso):
    return min(dias_retraso * MONTO_MULTA_DIARIA, MONTO_MULTA_MAXIMA) if dias_retraso > 0 else 0.0

# ---------------------------------------------------------
# 1. CATÁLOGO DE LIBROS CON BÚSQUEDA Y FILTROS
# ---------------------------------------------------------
@app.route('/')
def inicio():
    conexion = obtener_conexion()
    if not conexion:
        return "Error de conexión a la base de datos", 500

    cursor = conexion.cursor()

    cursor.execute("SELECT DISTINCT genero FROM dbo.Libros WHERE genero IS NOT NULL ORDER BY genero")
    generos = [fila[0] for fila in cursor.fetchall()]

    busqueda = request.args.get('q', '').strip()
    genero_seleccionado = request.args.get('genero', '').strip()
    solo_disponibles = request.args.get('disponible') == '1'

    consulta = """
        SELECT L.id_libro, L.titulo, A.nombre_autor, L.genero, L.anio_publicacion, L.cantidad_disponible
        FROM dbo.Libros L
        INNER JOIN dbo.Autores A ON L.id_autor = A.id_autor
        WHERE 1=1
    """
    parametros = []

    if busqueda:
        consulta += " AND (L.titulo LIKE ? OR A.nombre_autor LIKE ?)"
        patron = f"%{busqueda}%"
        parametros.extend([patron, patron])

    if genero_seleccionado:
        consulta += " AND L.genero = ?"
        parametros.append(genero_seleccionado)

    if solo_disponibles:
        consulta += " AND L.cantidad_disponible > 0"

    consulta += " ORDER BY L.titulo ASC"

    cursor.execute(consulta, parametros)
    libros = cursor.fetchall()
    conexion.close()
    
    return render_template(
        'index.html',
        libros=libros,
        generos=generos,
        busqueda=busqueda,
        genero_seleccionado=genero_seleccionado,
        solo_disponibles=solo_disponibles
    )

# ---------------------------------------------------------
# 2. SOLICITAR LIBRO (CON VALIDACIÓN DE MOROSIDAD Y LÍMITES)
# ---------------------------------------------------------
@app.route('/solicitar/<int:id_libro>', methods=['GET', 'POST'])
def solicitar_libro(id_libro):
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    id_miembro = session['id_miembro']
    rol = session.get('rol', 'Estudiante')

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    max_libros, dias_prestamo = obtener_reglas_rol(cursor, rol)

    # Validación 1: Bloqueo por préstamos atrasados o multas pendientes (morosidad)
    if tiene_bloqueo(cursor, id_miembro):
        conexion.close()
        flash("Solicitud bloqueada: tienes préstamos atrasados o multas pendientes de pago.", "danger")
        return redirect(url_for('estado_cuenta'))

    # Validación 2: Límite máximo de préstamos simultáneos según rol[cite: 31]
    cursor.execute("""
        SELECT COUNT(*) FROM dbo.Prestamos
        WHERE id_miembro = ? AND estado != 'Devuelto'
    """, (id_miembro,))
    prestamos_activos = cursor.fetchone()[0]

    if prestamos_activos >= max_libros:
        conexion.close()
        flash(f"Has alcanzado el límite máximo de {max_libros} préstamos activos para tu perfil ({rol})[cite: 31].", "warning")
        return redirect(url_for('mis_prestamos'))

    if request.method == 'POST':
        # La fecha límite la fija el servidor según el rol; nunca se acepta del formulario.
        fecha_limite = date.today() + timedelta(days=dias_prestamo)

        # Descuento atómico: solo procede si queda stock (evita existencias negativas y carreras).
        cursor.execute("""
            UPDATE dbo.Libros
            SET cantidad_disponible = cantidad_disponible - 1
            WHERE id_libro = ? AND cantidad_disponible > 0
        """, (id_libro,))
        if cursor.rowcount != 1:
            conexion.rollback()
            conexion.close()
            flash("El libro no se encuentra disponible.", "danger")
            return redirect(url_for('inicio'))

        cursor.execute("""
            INSERT INTO dbo.Prestamos (id_miembro, id_libro, fecha_prestamo, fecha_limite_devolucion, estado)
            VALUES (?, ?, GETDATE(), ?, 'Activo')
        """, (id_miembro, id_libro, fecha_limite))

        conexion.commit()
        conexion.close()
        flash("¡Préstamo registrado con éxito!", "success")
        return redirect(url_for('mis_prestamos'))

    cursor.execute("""
        SELECT L.id_libro, L.titulo, A.nombre_autor, L.genero, L.cantidad_disponible
        FROM dbo.Libros L
        INNER JOIN dbo.Autores A ON L.id_autor = A.id_autor
        WHERE L.id_libro = ?
    """, (id_libro,))
    
    libro_raw = cursor.fetchone()
    conexion.close()

    if not libro_raw or libro_raw[4] <= 0:
        flash("El libro no se encuentra disponible.", "danger")
        return redirect(url_for('inicio'))

    libro = {
        'id_libro': libro_raw[0],
        'titulo': libro_raw[1],
        'nombre_autor': libro_raw[2],
        'genero': libro_raw[3]
    }

    fecha_sugerida = (date.today() + timedelta(days=dias_prestamo)).strftime('%Y-%m-%d')
    return render_template(
        'solicitar.html',
        libro=libro,
        fecha_sugerida=fecha_sugerida,
        max_libros=max_libros,
        dias_prestamo=dias_prestamo
    )

# ---------------------------------------------------------
# 3. RENOVAR PRÉSTAMO EN LÍNEA (SEGÚN DÍAS DEL ROL)
# ---------------------------------------------------------
@app.route('/prestamos/renovar/<int:id_prestamo>', methods=['POST'])
def renovar_prestamo(id_prestamo):
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    id_miembro = session['id_miembro']
    rol = session.get('rol', 'Estudiante')

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    _, dias_renovacion = obtener_reglas_rol(cursor, rol)

    if tiene_bloqueo(cursor, id_miembro):
        conexion.close()
        flash("No es posible renovar con préstamos vencidos o multas pendientes.", "danger")
        return redirect(url_for('estado_cuenta'))

    cursor.execute("""
        SELECT fecha_limite_devolucion, estado 
        FROM dbo.Prestamos 
        WHERE id_prestamo = ? AND id_miembro = ?
    """, (id_prestamo, id_miembro))
    prestamo = cursor.fetchone()

    if not prestamo:
        conexion.close()
        flash("Préstamo no encontrado.", "danger")
        return redirect(url_for('mis_prestamos'))

    fecha_limite = prestamo[0]
    estado = prestamo[1]

    if isinstance(fecha_limite, str):
        fecha_limite = datetime.strptime(fecha_limite, "%Y-%m-%d").date()
    elif isinstance(fecha_limite, datetime):
        fecha_limite = fecha_limite.date()

    if estado != 'Activo' or date.today() > fecha_limite:
        conexion.close()
        flash("No es posible renovar un préstamo vencido o con multa pendiente.", "danger")
        return redirect(url_for('mis_prestamos'))

    cursor.execute("""
        UPDATE dbo.Prestamos
        SET fecha_limite_devolucion = DATEADD(day, ?, fecha_limite_devolucion)
        WHERE id_prestamo = ?
    """, (dias_renovacion, id_prestamo))

    conexion.commit()
    conexion.close()

    flash(f"Préstamo renovado correctamente por {dias_renovacion} días adicionales.", "success")
    return redirect(url_for('mis_prestamos'))

# ---------------------------------------------------------
# 4. PANEL DE BIBLIOTECARIO Y CATALOGACIÓN
# ---------------------------------------------------------
@app.route('/admin')
def panel_admin():
    if session.get('rol') != 'Bibliotecario':
        flash("Acceso denegado: esta sección es exclusiva para personal bibliotecario.", "danger")
        return redirect(url_for('inicio'))

    conexion = obtener_conexion()
    cursor = conexion.cursor()

    # Lista de autores para el formulario de nuevo libro
    cursor.execute("SELECT id_autor, nombre_autor FROM dbo.Autores ORDER BY nombre_autor ASC")
    autores = [{'id_autor': a[0], 'nombre_autor': a[1]} for a in cursor.fetchall()]

    # Lista global de préstamos activos/atrasados para atención en mostrador
    cursor.execute("""
        SELECT P.id_prestamo, M.nombre_miembro, M.rol, L.titulo, P.fecha_limite_devolucion, P.estado
        FROM dbo.Prestamos P
        INNER JOIN dbo.Miembros M ON P.id_miembro = M.id_miembro
        INNER JOIN dbo.Libros L ON P.id_libro = L.id_libro
        WHERE P.estado != 'Devuelto'
        ORDER BY P.fecha_limite_devolucion ASC
    """)
    hoy = date.today()
    prestamos = []
    for p in cursor.fetchall():
        f_lim = p[4]
        if isinstance(f_lim, str):
            f_lim = datetime.strptime(f_lim, "%Y-%m-%d").date()
        elif isinstance(f_lim, datetime):
            f_lim = f_lim.date()

        prestamos.append({
            'id_prestamo': p[0],
            'nombre_miembro': p[1],
            'rol': p[2],
            'titulo': p[3],
            'fecha_limite': p[4],
            'atrasado': (p[5] == 'Atrasado' or hoy > f_lim)
        })

    cursor.execute("""
        SELECT id_miembro, nombre_miembro, correo, rol, CASE WHEN password_hash IS NULL THEN 0 ELSE 1 END
        FROM dbo.Miembros ORDER BY nombre_miembro ASC
    """)
    miembros = [{'id_miembro': m[0], 'nombre_miembro': m[1], 'correo': m[2], 'rol': m[3], 'tiene_clave': m[4]}
                for m in cursor.fetchall()]

    cursor.execute("SELECT tipo, max_libros, dias_prestamo FROM dbo.TiposCliente ORDER BY tipo")
    tipos_cliente = [{'tipo': t[0], 'max_libros': t[1], 'dias_prestamo': t[2]} for t in cursor.fetchall()]

    cursor.execute("SELECT id_tipo_pago, nombre FROM dbo.TiposPago ORDER BY nombre")
    tipos_pago = [{'id_tipo_pago': t[0], 'nombre': t[1]} for t in cursor.fetchall()]

    cursor.execute("""
        SELECT MU.id_multa, M.nombre_miembro, L.titulo, MU.dias_retraso, MU.monto, MU.fecha_generada, M.id_miembro
        FROM dbo.Multas MU
        INNER JOIN dbo.Prestamos P ON P.id_prestamo = MU.id_prestamo
        INNER JOIN dbo.Miembros M ON M.id_miembro = P.id_miembro
        INNER JOIN dbo.Libros L ON L.id_libro = P.id_libro
        WHERE MU.fecha_pago IS NULL
        ORDER BY MU.fecha_generada ASC
    """)
    multas = [{'id_multa': m[0], 'nombre_miembro': m[1], 'titulo': m[2], 'dias_retraso': m[3],
               'monto': m[4], 'fecha_generada': m[5], 'id_miembro': m[6]} for m in cursor.fetchall()]

    conexion.close()
    return render_template('admin.html', autores=autores, prestamos=prestamos, miembros=miembros,
                           tipos_cliente=tipos_cliente, tipos_pago=tipos_pago, multas=multas)

@app.route('/admin/tipo_cliente', methods=['POST'])
def admin_tipo_cliente():
    if session.get('rol') != 'Bibliotecario':
        return redirect(url_for('inicio'))

    max_libros = request.form.get('max_libros', type=int)
    dias = request.form.get('dias_prestamo', type=int)
    if not max_libros or not dias or not (1 <= max_libros <= 50) or not (1 <= dias <= 90):
        flash("Límites inválidos: libros 1-50 y días 1-90.", "danger")
        return redirect(url_for('panel_admin'))

    conexion = obtener_conexion()
    n = conexion.execute("UPDATE dbo.TiposCliente SET max_libros = ?, dias_prestamo = ? WHERE tipo = ?",
                         (max_libros, dias, request.form.get('tipo', ''))).rowcount
    conexion.commit()
    conexion.close()
    flash("Tipo de cliente actualizado." if n else "Tipo de cliente no encontrado.", "success" if n else "danger")
    return redirect(url_for('panel_admin'))

@app.route('/admin/multa/<int:id_multa>/cobrar', methods=['POST'])
def admin_cobrar_multa(id_multa):
    if session.get('rol') != 'Bibliotecario':
        return redirect(url_for('inicio'))

    conexion = obtener_conexion()
    try:
        # Solo cobra si sigue pendiente (atómico: no hay doble cobro). El tipo de pago lo valida la FK.
        n = conexion.execute("""
            UPDATE dbo.Multas SET id_tipo_pago = ?, fecha_pago = SYSDATETIME(), recibido_por = ?
            WHERE id_multa = ? AND fecha_pago IS NULL
        """, (request.form.get('id_tipo_pago', type=int), session['id_miembro'], id_multa)).rowcount
        conexion.commit()
    except pyodbc.IntegrityError:
        n = 0
    finally:
        conexion.close()

    if not n:
        flash("Multa no encontrada, ya cobrada o tipo de pago inválido.", "danger")
        return redirect(url_for('panel_admin'))
    flash("Multa cobrada. Recibo generado.", "success")
    return redirect(url_for('recibo_multa', id_multa=id_multa))

@app.route('/admin/miembro/clave', methods=['POST'])
def admin_clave_miembro():
    if session.get('rol') != 'Bibliotecario':
        return redirect(url_for('inicio'))

    clave = request.form.get('clave', '')
    if len(clave) < CLAVE_MIN:
        flash(f"La contraseña debe tener al menos {CLAVE_MIN} caracteres.", "danger")
        return redirect(url_for('panel_admin'))

    conexion = obtener_conexion()
    n = conexion.execute("UPDATE dbo.Miembros SET password_hash = ? WHERE id_miembro = ?",
                         (generate_password_hash(clave), request.form.get('id_miembro', type=int))).rowcount
    conexion.commit()
    conexion.close()
    flash("Contraseña asignada." if n else "Miembro no encontrado.", "success" if n else "danger")
    return redirect(url_for('panel_admin'))

@app.route('/admin/libro/nuevo', methods=['POST'])
def admin_nuevo_libro():
    if session.get('rol') != 'Bibliotecario':
        return redirect(url_for('inicio'))

    titulo = request.form['titulo'].strip()
    id_autor = request.form.get('id_autor', type=int)
    genero = request.form['genero'].strip()
    anio = request.form.get('anio_publicacion', type=int)
    editorial = request.form.get('editorial', '').strip() or None
    cantidad = request.form.get('cantidad_disponible', type=int)
    if not titulo or id_autor is None or cantidad is None or cantidad < 1:
        flash("Datos del libro inválidos.", "danger")
        return redirect(url_for('panel_admin'))

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    cursor.execute("""
        INSERT INTO dbo.Libros (titulo, genero, anio_publicacion, editorial, cantidad_disponible, id_autor)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (titulo, genero, anio, editorial, cantidad, id_autor))
    conexion.commit()
    conexion.close()

    flash(f"Libro '{titulo}' agregado correctamente al catálogo.", "success")
    return redirect(url_for('panel_admin'))

@app.route('/admin/autor/nuevo', methods=['POST'])
def admin_nuevo_autor():
    if session.get('rol') != 'Bibliotecario':
        return redirect(url_for('inicio'))

    nombre = request.form['nombre_autor'].strip()
    nacionalidad = request.form.get('nacionalidad', '').strip() or None
    biografia = request.form.get('biografia', '').strip() or None

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    cursor.execute("""
        INSERT INTO dbo.Autores (nombre_autor, nacionalidad, biografia)
        VALUES (?, ?, ?)
    """, (nombre, nacionalidad, biografia))
    conexion.commit()
    conexion.close()

    flash(f"Autor '{nombre}' registrado con éxito.", "success")
    return redirect(url_for('panel_admin'))

@app.route('/admin/miembro/nuevo', methods=['POST'])
def admin_nuevo_miembro():
    if session.get('rol') != 'Bibliotecario':
        return redirect(url_for('inicio'))

    nombre = request.form['nombre_miembro'].strip()
    rol = request.form['rol']
    correo = request.form['correo'].strip()
    telefono = request.form.get('telefono', '').strip() or None
    direccion = request.form.get('direccion', '').strip() or None
    clave = request.form.get('clave', '')

    if not nombre or not correo or len(clave) < CLAVE_MIN:  # el tipo de cliente lo valida la FK a dbo.TiposCliente
        flash(f"Datos inválidos: nombre, correo y contraseña de {CLAVE_MIN}+ caracteres son obligatorios.", "danger")
        return redirect(url_for('panel_admin'))

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    try:
        cursor.execute("""
            INSERT INTO dbo.Miembros (nombre_miembro, direccion, telefono, correo, fecha_membresia, rol, password_hash)
            VALUES (?, ?, ?, ?, GETDATE(), ?, ?)
        """, (nombre, direccion, telefono, correo, rol, generate_password_hash(clave)))
        conexion.commit()
    except pyodbc.IntegrityError:
        flash(f"El correo '{correo}' ya está registrado o el tipo de cliente no existe.", "danger")
        return redirect(url_for('panel_admin'))
    finally:
        conexion.close()

    flash(f"Usuario '{nombre}' ({rol}) registrado con éxito.", "success")
    return redirect(url_for('panel_admin'))

# ---------------------------------------------------------
# 5. DASHBOARD DE REPORTES Y ESTADÍSTICAS
# ---------------------------------------------------------
@app.route('/reportes')
def reportes():
    if session.get('rol') != 'Bibliotecario':  # incluye nombres de miembros morosos
        flash("Acceso denegado: esta sección es exclusiva para personal bibliotecario.", "danger")
        return redirect(url_for('login') if 'id_miembro' not in session else url_for('inicio'))

    conexion = obtener_conexion()
    if not conexion:
        return "Error de conexión a la base de datos", 500

    cursor = conexion.cursor()

    cursor.execute("SELECT COUNT(*) FROM dbo.Libros")
    total_titulos = cursor.fetchone()[0]

    cursor.execute("SELECT ISNULL(SUM(cantidad_disponible), 0) FROM dbo.Libros")
    ejemplares_disponibles = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM dbo.Miembros")
    total_miembros = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM dbo.Prestamos 
        WHERE estado != 'Devuelto' AND (estado = 'Atrasado' OR fecha_limite_devolucion < CAST(GETDATE() AS DATE))
    """)
    prestamos_atrasados = cursor.fetchone()[0]

    kpis = {
        'total_titulos': total_titulos,
        'ejemplares_disponibles': ejemplares_disponibles,
        'total_miembros': total_miembros,
        'prestamos_atrasados': prestamos_atrasados
    }

    cursor.execute("""
        SELECT TOP 10 L.titulo, COUNT(P.id_prestamo) AS veces_prestado
        FROM dbo.Prestamos P
        INNER JOIN dbo.Libros L ON P.id_libro = L.id_libro
        GROUP BY L.titulo
        ORDER BY veces_prestado DESC
    """)
    libros_top = cursor.fetchall()
    chart_libros = {
        'labels': [row[0] for row in libros_top],
        'data': [row[1] for row in libros_top]
    }

    cursor.execute("""
        SELECT ISNULL(L.genero, 'Sin género') AS genero, COUNT(P.id_prestamo) AS total_prestamos
        FROM dbo.Prestamos P
        INNER JOIN dbo.Libros L ON P.id_libro = L.id_libro
        GROUP BY L.genero
        ORDER BY total_prestamos DESC
    """)
    generos_pop = cursor.fetchall()
    chart_generos = {
        'labels': [row[0] for row in generos_pop],
        'data': [row[1] for row in generos_pop]
    }

    nombres_meses = {
        1: 'Ene', 2: 'Feb', 3: 'Mar', 4: 'Abr', 5: 'May', 6: 'Jun',
        7: 'Jul', 8: 'Ago', 9: 'Sep', 10: 'Oct', 11: 'Nov', 12: 'Dic'
    }
    cursor.execute("""
        SELECT YEAR(fecha_prestamo) AS anio, MONTH(fecha_prestamo) AS mes, COUNT(*) AS total_prestamos
        FROM dbo.Prestamos
        GROUP BY YEAR(fecha_prestamo), MONTH(fecha_prestamo)
        ORDER BY anio ASC, mes ASC
    """)
    mensual_raw = cursor.fetchall()
    chart_mensual = {
        'labels': [f"{nombres_meses.get(row[1], row[1])} {row[0]}" for row in mensual_raw],
        'data': [row[2] for row in mensual_raw]
    }

    cursor.execute("""
        SELECT M.nombre_miembro, L.titulo, P.fecha_limite_devolucion
        FROM dbo.Prestamos P
        INNER JOIN dbo.Miembros M ON P.id_miembro = M.id_miembro
        INNER JOIN dbo.Libros L ON P.id_libro = L.id_libro
        WHERE P.estado != 'Devuelto' AND (P.estado = 'Atrasado' OR P.fecha_limite_devolucion < CAST(GETDATE() AS DATE))
        ORDER BY P.fecha_limite_devolucion ASC
    """)
    atrasados_raw = cursor.fetchall()
    hoy = date.today()
    atrasados = []

    for row in atrasados_raw:
        fecha_lim = row[2]
        if isinstance(fecha_lim, str):
            fecha_lim = datetime.strptime(fecha_lim, "%Y-%m-%d").date()
        elif isinstance(fecha_lim, datetime):
            fecha_lim = fecha_lim.date()

        dias_retraso = (hoy - fecha_lim).days if hoy > fecha_lim else 0
        multa = min(dias_retraso * MONTO_MULTA_DIARIA, MONTO_MULTA_MAXIMA) if dias_retraso > 0 else 0.0

        atrasados.append({
            'nombre_miembro': row[0],
            'titulo': row[1],
            'fecha_limite': row[2],
            'dias_retraso': dias_retraso,
            'multa': round(multa, 2)
        })

    cursor.execute("""
        SELECT ISNULL(genero, 'Sin género') AS genero, COUNT(*) AS cantidad_libros, ISNULL(SUM(cantidad_disponible), 0) AS ejemplares
        FROM dbo.Libros
        GROUP BY genero
        ORDER BY cantidad_libros DESC
    """)
    generos_inv_raw = cursor.fetchall()
    inventario_generos = [
        {'genero': row[0], 'cantidad_libros': row[1], 'ejemplares': row[2]}
        for row in generos_inv_raw
    ]

    conexion.close()

    return render_template(
        'reportes.html',
        fecha_actual=hoy.strftime('%d/%m/%Y'),
        kpis=kpis,
        chart_libros=chart_libros,
        chart_generos=chart_generos,
        chart_mensual=chart_mensual,
        atrasados=atrasados,
        inventario_generos=inventario_generos
    )

# ---------------------------------------------------------
# 6. INICIO Y CIERRE DE SESIÓN
# ---------------------------------------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        ip = request.remote_addr
        if login_bloqueado(ip):
            return render_template('login.html', error="Demasiados intentos fallidos. Espera 15 minutos."), 429

        correo = request.form.get('correo', '').strip()
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("SELECT id_miembro, nombre_miembro, correo, rol, password_hash FROM dbo.Miembros WHERE correo = ?", (correo,))
        usuario = cursor.fetchone()
        conexion.close()

        hash_guardado = usuario[4] if usuario else None
        # Siempre se verifica un hash (real o falso) para no revelar por tiempo si el correo existe.
        if not check_password_hash(hash_guardado or HASH_FALSO, request.form.get('clave', '')) or not hash_guardado:
            FALLOS_LOGIN[ip].append(time.time())
            return render_template('login.html', error="Correo o contraseña incorrectos."), 401

        session.clear()  # sesión nueva al autenticarse
        session['id_miembro'] = usuario[0]
        session['nombre_miembro'] = usuario[1]
        session['correo_miembro'] = usuario[2]
        session['rol'] = usuario[3]

        if usuario[3] == 'Bibliotecario':
            return redirect(url_for('panel_admin'))
        return redirect(url_for('mis_prestamos'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('inicio'))

# ---------------------------------------------------------
# 7. MIS PRÉSTAMOS PENDIENTES
# ---------------------------------------------------------
@app.route('/mis_prestamos')
def mis_prestamos():
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    id_miembro = session['id_miembro']
    conexion = obtener_conexion()
    cursor = conexion.cursor()

    cursor.execute("""
        SELECT P.id_prestamo, L.titulo, P.fecha_prestamo, P.fecha_limite_devolucion, P.estado
        FROM dbo.Prestamos P
        INNER JOIN dbo.Libros L ON P.id_libro = L.id_libro
        WHERE P.id_miembro = ? AND P.estado != 'Devuelto'
        ORDER BY P.fecha_prestamo DESC
    """, (id_miembro,))
    
    registros = cursor.fetchall()
    conexion.close()

    hoy = date.today()
    prestamos_alumno = []

    for r in registros:
        fecha_limite = r[3]
        if isinstance(fecha_limite, str):
            fecha_limite = datetime.strptime(fecha_limite, "%Y-%m-%d").date()
        elif isinstance(fecha_limite, datetime):
            fecha_limite = fecha_limite.date()

        dias_retraso = (hoy - fecha_limite).days if hoy > fecha_limite else 0
        multa_calculada = min(dias_retraso * MONTO_MULTA_DIARIA, MONTO_MULTA_MAXIMA) if dias_retraso > 0 else 0.0

        prestamos_alumno.append({
            'id_prestamo': r[0],
            'titulo': r[1],
            'fecha_prestamo': r[2],
            'fecha_limite_devolucion': r[3],
            'estado': r[4],
            'dias_retraso': dias_retraso,
            'multa': round(multa_calculada, 2)
        })

    return render_template('mis_prestamos.html', prestamos=prestamos_alumno)

# ---------------------------------------------------------
# 8. PROCESAR DEVOLUCIÓN Y CALCULAR MULTA
# ---------------------------------------------------------
@app.route('/prestamos/devolver/<int:id_prestamo>', methods=['GET', 'POST'])
def devolver_libro(id_prestamo):
    # Solo el bibliotecario recibe el libro físico en mostrador; el miembro no puede marcarse a sí mismo como devuelto.
    if session.get('rol') != 'Bibliotecario':
        flash("Las devoluciones se registran en mostrador por el personal bibliotecario.", "warning")
        return redirect(url_for('login') if 'id_miembro' not in session else url_for('mis_prestamos'))

    conexion = obtener_conexion()
    cursor = conexion.cursor()

    if request.method == 'POST':
        # Marca como devuelto solo si aún no lo estaba (atómico: evita doble devolución y stock inflado).
        cursor.execute("""
            UPDATE dbo.Prestamos SET estado = 'Devuelto'
            OUTPUT INSERTED.id_libro, INSERTED.id_miembro,
                   DATEDIFF(day, INSERTED.fecha_limite_devolucion, CAST(GETDATE() AS DATE))
            WHERE id_prestamo = ? AND estado != 'Devuelto'
        """, (id_prestamo,))
        resultado_libro = cursor.fetchone()

        if not resultado_libro:
            conexion.rollback()
            conexion.close()
            flash("Préstamo no encontrado o ya devuelto.", "danger")
            return redirect(url_for('panel_admin'))

        id_libro, id_miembro, dias_retraso = resultado_libro
        cursor.execute("""
            INSERT INTO dbo.Devoluciones (id_prestamo, fecha_devolucion, observaciones)
            VALUES (?, GETDATE(), ?)
        """, (id_prestamo, request.form.get('observaciones', '').strip() or None))
        cursor.execute("UPDATE dbo.Libros SET cantidad_disponible = cantidad_disponible + 1 WHERE id_libro = ?", (id_libro,))

        # Devolución con atraso: la multa queda registrada (pendiente de cobro) y bloquea al miembro hasta pagarla.
        monto = calcular_multa(dias_retraso)
        if monto > 0:
            cursor.execute("INSERT INTO dbo.Multas (id_prestamo, dias_retraso, monto) VALUES (?, ?, ?)",
                           (id_prestamo, dias_retraso, monto))

        conexion.commit()
        conexion.close()
        if monto > 0:
            flash(f"Devolución registrada. Multa de Q {monto:.2f} generada; cóbrala en la pestaña Multas.", "warning")
            return redirect(url_for('estado_cuenta', id_miembro=id_miembro))
        flash("Devolución registrada y stock actualizado.", "success")
        return redirect(url_for('panel_admin'))

    cursor.execute("""
        SELECT P.id_prestamo, M.nombre_miembro, L.titulo, P.fecha_limite_devolucion
        FROM dbo.Prestamos P
        INNER JOIN dbo.Miembros M ON P.id_miembro = M.id_miembro
        INNER JOIN dbo.Libros L ON P.id_libro = L.id_libro
        WHERE P.id_prestamo = ? AND P.estado != 'Devuelto'
    """, (id_prestamo,))
    
    prestamo_raw = cursor.fetchone()
    conexion.close()

    if not prestamo_raw:
        return "Préstamo no encontrado", 404

    prestamo = {
        'id_prestamo': prestamo_raw[0],
        'nombre_miembro': prestamo_raw[1],
        'titulo': prestamo_raw[2],
        'fecha_limite_devolucion': prestamo_raw[3]
    }

    fecha_limite = prestamo_raw[3]
    if isinstance(fecha_limite, str):
        fecha_limite = datetime.strptime(fecha_limite, "%Y-%m-%d").date()
    elif isinstance(fecha_limite, datetime):
        fecha_limite = fecha_limite.date()
    
    hoy = date.today()
    dias_retraso = (hoy - fecha_limite).days if hoy > fecha_limite else 0
    multa = min(dias_retraso * MONTO_MULTA_DIARIA, MONTO_MULTA_MAXIMA) if dias_retraso > 0 else 0.0

    return render_template('devolver.html', prestamo=prestamo, dias_retraso=dias_retraso, multa=f"{multa:.2f}")

# ---------------------------------------------------------
# 9. ESTADO DE CUENTA (préstamos, multas, pagos y reservas)
# ---------------------------------------------------------
@app.route('/estado_cuenta')
def estado_cuenta():
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    # Cada miembro ve solo el suyo; el bibliotecario puede consultar cualquiera con ?id_miembro=
    id_miembro = session['id_miembro']
    if session.get('rol') == 'Bibliotecario':
        id_miembro = request.args.get('id_miembro', id_miembro, type=int)

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    cursor.execute("""
        SELECT M.id_miembro, M.nombre_miembro, M.correo, M.rol, M.fecha_membresia, T.max_libros, T.dias_prestamo
        FROM dbo.Miembros M INNER JOIN dbo.TiposCliente T ON T.tipo = M.rol
        WHERE M.id_miembro = ?
    """, (id_miembro,))
    m = cursor.fetchone()
    if not m:
        conexion.close()
        abort(404)
    miembro = {'id_miembro': m[0], 'nombre_miembro': m[1], 'correo': m[2], 'rol': m[3],
               'fecha_membresia': m[4], 'max_libros': m[5], 'dias_prestamo': m[6]}

    cursor.execute("""
        SELECT L.titulo, P.fecha_prestamo, P.fecha_limite_devolucion,
               DATEDIFF(day, P.fecha_limite_devolucion, CAST(GETDATE() AS DATE))
        FROM dbo.Prestamos P INNER JOIN dbo.Libros L ON L.id_libro = P.id_libro
        WHERE P.id_miembro = ? AND P.estado != 'Devuelto'
        ORDER BY P.fecha_limite_devolucion
    """, (id_miembro,))
    prestamos = [{'titulo': r[0], 'fecha_prestamo': r[1], 'fecha_limite': r[2],
                  'dias_retraso': max(r[3], 0), 'multa_estimada': calcular_multa(r[3])} for r in cursor.fetchall()]

    cursor.execute("""
        SELECT MU.id_multa, L.titulo, MU.dias_retraso, MU.monto, MU.fecha_generada, MU.fecha_pago, TP.nombre
        FROM dbo.Multas MU
        INNER JOIN dbo.Prestamos P ON P.id_prestamo = MU.id_prestamo
        INNER JOIN dbo.Libros L ON L.id_libro = P.id_libro
        LEFT JOIN dbo.TiposPago TP ON TP.id_tipo_pago = MU.id_tipo_pago
        WHERE P.id_miembro = ?
        ORDER BY MU.fecha_generada DESC
    """, (id_miembro,))
    multas = [{'id_multa': r[0], 'titulo': r[1], 'dias_retraso': r[2], 'monto': r[3], 'fecha_generada': r[4],
               'fecha_pago': r[5], 'tipo_pago': r[6]} for r in cursor.fetchall()]

    cursor.execute("""
        SELECT S.nombre, R.fecha, R.hora_inicio
        FROM dbo.ReservasSala R INNER JOIN dbo.Salas S ON S.id_sala = R.id_sala
        WHERE R.id_miembro = ? AND R.estado = 'Activa' AND R.fecha >= CAST(GETDATE() AS DATE)
        ORDER BY R.fecha, R.hora_inicio
    """, (id_miembro,))
    reservas = [{'sala': r[0], 'fecha': r[1], 'hora_inicio': r[2]} for r in cursor.fetchall()]

    bloqueado = tiene_bloqueo(cursor, id_miembro)
    conexion.close()

    resumen = {
        'pendiente': sum(x['monto'] for x in multas if not x['fecha_pago']),
        'pagado': sum(x['monto'] for x in multas if x['fecha_pago']),
        'estimado': sum(p['multa_estimada'] for p in prestamos),
    }
    return render_template('estado_cuenta.html', miembro=miembro, prestamos=prestamos, multas=multas,
                           reservas=reservas, resumen=resumen, bloqueado=bloqueado)

# ---------------------------------------------------------
# 10. RECIBO POR MULTA (imprimible)
# ---------------------------------------------------------
@app.route('/recibo/<int:id_multa>')
def recibo_multa(id_multa):
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    cursor.execute("""
        SELECT MU.id_multa, M.id_miembro, M.nombre_miembro, M.correo, M.rol, L.titulo, P.fecha_prestamo,
               P.fecha_limite_devolucion, MU.dias_retraso, MU.monto, MU.fecha_pago, TP.nombre, B.nombre_miembro
        FROM dbo.Multas MU
        INNER JOIN dbo.Prestamos P ON P.id_prestamo = MU.id_prestamo
        INNER JOIN dbo.Miembros M ON M.id_miembro = P.id_miembro
        INNER JOIN dbo.Libros L ON L.id_libro = P.id_libro
        INNER JOIN dbo.TiposPago TP ON TP.id_tipo_pago = MU.id_tipo_pago
        INNER JOIN dbo.Miembros B ON B.id_miembro = MU.recibido_por
        WHERE MU.id_multa = ?
    """, (id_multa,))
    r = cursor.fetchone()
    conexion.close()

    # Solo multas cobradas tienen recibo, y solo las ve su dueño o el bibliotecario (404 igual: no revela si existe).
    if not r or (session.get('rol') != 'Bibliotecario' and r[1] != session['id_miembro']):
        abort(404)

    recibo = {'numero': r[0], 'nombre_miembro': r[2], 'correo': r[3], 'rol': r[4], 'titulo': r[5],
              'fecha_prestamo': r[6], 'fecha_limite': r[7], 'dias_retraso': r[8], 'monto': r[9],
              'fecha_pago': r[10], 'tipo_pago': r[11], 'recibido_por': r[12]}
    return render_template('recibo.html', recibo=recibo, monto_diario=MONTO_MULTA_DIARIA)

# ---------------------------------------------------------
# 11. RESERVACIÓN DE SALAS (6 salas, bloques de 2 h)
# ---------------------------------------------------------
def leer_fecha(texto):
    try:
        return date.fromisoformat(texto or '')
    except ValueError:
        return None

@app.route('/salas')
def salas():
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    ahora = datetime.now()
    hoy = ahora.date()
    max_fecha = hoy + timedelta(days=DIAS_ANTICIPACION_SALA)
    fecha = min(max(leer_fecha(request.args.get('fecha')) or hoy, hoy), max_fecha)

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    cursor.execute("SELECT id_sala, nombre, capacidad FROM dbo.Salas ORDER BY id_sala")
    lista_salas = [{'id_sala': s[0], 'nombre': s[1], 'capacidad': s[2]} for s in cursor.fetchall()]
    cursor.execute("""
        SELECT R.id_reserva, R.id_sala, R.hora_inicio, R.id_miembro, M.nombre_miembro
        FROM dbo.ReservasSala R INNER JOIN dbo.Miembros M ON M.id_miembro = R.id_miembro
        WHERE R.fecha = ? AND R.estado = 'Activa'
    """, (fecha,))
    ocupadas = {(r[1], r[2]): {'id_reserva': r[0], 'id_miembro': r[3], 'nombre': r[4]} for r in cursor.fetchall()}
    conexion.close()

    return render_template('salas.html', fecha=fecha, hoy=hoy, max_fecha=max_fecha, salas=lista_salas,
                           bloques=BLOQUES_SALA, ocupadas=ocupadas,
                           pasado={h: fecha == hoy and h <= ahora.hour for h in BLOQUES_SALA})

@app.route('/salas/reservar', methods=['POST'])
def reservar_sala():
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    id_miembro = session['id_miembro']
    id_sala = request.form.get('id_sala', type=int)
    hora = request.form.get('hora_inicio', type=int)
    fecha = leer_fecha(request.form.get('fecha'))
    ahora = datetime.now()
    hoy = ahora.date()

    if (fecha is None or id_sala is None or hora not in BLOQUES_SALA
            or not hoy <= fecha <= hoy + timedelta(days=DIAS_ANTICIPACION_SALA)
            or (fecha == hoy and hora <= ahora.hour)):
        flash(f"Bloque inválido: elige un bloque futuro dentro de los próximos {DIAS_ANTICIPACION_SALA} días.", "danger")
        return redirect(url_for('salas'))

    conexion = obtener_conexion()
    cursor = conexion.cursor()
    try:
        if tiene_bloqueo(cursor, id_miembro):
            flash("Reserva bloqueada: tienes préstamos atrasados o multas pendientes.", "danger")
            return redirect(url_for('estado_cuenta'))

        cursor.execute("""
            SELECT COUNT(*) FROM dbo.ReservasSala
            WHERE id_miembro = ? AND estado = 'Activa' AND fecha >= CAST(GETDATE() AS DATE)
        """, (id_miembro,))
        if cursor.fetchone()[0] >= MAX_RESERVAS_ACTIVAS:
            flash(f"Ya tienes {MAX_RESERVAS_ACTIVAS} reservas activas; cancela una para reservar otra.", "warning")
            return redirect(url_for('salas', fecha=fecha.isoformat()))

        # El índice único UX_ReservasSala_bloque impide el choque aunque dos personas reserven al mismo tiempo.
        cursor.execute("INSERT INTO dbo.ReservasSala (id_sala, id_miembro, fecha, hora_inicio) VALUES (?, ?, ?, ?)",
                       (id_sala, id_miembro, fecha, hora))
        conexion.commit()
        flash(f"Sala reservada el {fecha.strftime('%d/%m/%Y')} de {hora:02d}:00 a {hora + 2:02d}:00.", "success")
    except pyodbc.IntegrityError:
        flash("Ese bloque ya está reservado (o la sala no existe). Elige otro.", "danger")
    finally:
        conexion.close()
    return redirect(url_for('salas', fecha=fecha.isoformat()))

@app.route('/salas/cancelar/<int:id_reserva>', methods=['POST'])
def cancelar_reserva(id_reserva):
    if 'id_miembro' not in session:
        return redirect(url_for('login'))

    # El dueño cancela la suya; el bibliotecario cualquiera. Solo reservas activas de hoy en adelante.
    conexion = obtener_conexion()
    n = conexion.execute("""
        UPDATE dbo.ReservasSala SET estado = 'Cancelada'
        WHERE id_reserva = ? AND estado = 'Activa' AND fecha >= CAST(GETDATE() AS DATE)
          AND (id_miembro = ? OR ? = 1)
    """, (id_reserva, session['id_miembro'], 1 if session.get('rol') == 'Bibliotecario' else 0)).rowcount
    conexion.commit()
    conexion.close()
    flash("Reserva cancelada." if n else "Reserva no encontrada o no se puede cancelar.", "success" if n else "danger")
    return redirect(url_for('salas', fecha=request.form.get('fecha') or None))

if __name__ == '__main__':
    app.run(debug=os.environ.get('FLASK_DEBUG') == '1')  # debug solo si se pide explícitamente (nunca expuesto)
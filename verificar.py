"""Verificación de punta a punta contra la app desplegada (stdlib + docker compose). Se corre desde esta carpeta.

Uso: python3 -I verificar.py https://<IP>:<PUERTO> BIB_CORREO BIB_CLAVE

Toma un Estudiante sin pendientes, le pone una contraseña temporal y prueba seguridad, reservas de sala,
multas, cobro y recibo. Al final borra todo lo que creó y quita la contraseña temporal.
La última prueba (fuerza bruta) bloquea la IP 15 min: `docker compose restart web` lo reinicia.
"""
import os, re, secrets, ssl, subprocess, sys, http.cookiejar, urllib.error, urllib.parse, urllib.request
from datetime import date, timedelta

BASE, BIB, BIB_PW = sys.argv[1:4]
DIR = os.path.dirname(os.path.abspath(__file__))
CTX = ssl._create_unverified_context()  # certificado autofirmado
MANANA = (date.today() + timedelta(days=1)).isoformat()


def sql(q):
    return subprocess.run(['docker', 'compose', 'exec', '-T', 'db', '/opt/mssql-tools18/bin/sqlcmd', '-C', '-I', '-b',
                           '-S', '127.0.0.1', '-U', 'sa', '-h-1', '-W', '-d', 'Biblioteca', '-Q', 'SET NOCOUNT ON; ' + q],
                          cwd=DIR, capture_output=True, text=True, check=True).stdout.strip()


class SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def cliente():
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX),
                                     urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), SinRedireccion)
    def pedir(ruta, datos=None):
        try:
            r = op.open(BASE + ruta, urllib.parse.urlencode(datos).encode() if datos is not None else None)
        except urllib.error.HTTPError as e:
            r = e
        return r.status, r.headers, r.read().decode()
    return pedir


def csrf(pedir, ruta='/login'):
    return re.search(r'name="csrf" value="([^"]+)"', pedir(ruta)[2]).group(1)


def post(pedir, ruta, datos, origen='/salas'):
    return pedir(ruta, {**datos, 'csrf': csrf(pedir, origen)})


def entrar(correo, clave):
    p = cliente()
    s = post(p, '/login', {'correo': correo, 'clave': clave}, '/login')[0]
    assert s == 302, f'login {correo}: {s}'
    return p


def ok(msg):
    print('OK ', msg)


EST = sql("""SELECT TOP 1 correo FROM dbo.Miembros M WHERE rol = N'Estudiante'
    AND NOT EXISTS (SELECT 1 FROM dbo.Prestamos P WHERE P.id_miembro = M.id_miembro AND P.estado <> N'Devuelto')
    AND NOT EXISTS (SELECT 1 FROM dbo.ReservasSala R WHERE R.id_miembro = M.id_miembro AND R.estado = N'Activa')
    ORDER BY id_miembro""")
EST_PW = secrets.token_hex(12)
subprocess.run(['docker', 'compose', 'exec', '-T', 'web', 'flask', '--app', 'app', 'set-password', EST, '--clave', EST_PW],
               cwd=DIR, check=True, capture_output=True)
print(f'Estudiante de prueba: {EST}\n')
id_prestamo = None

try:
    # --- Seguridad base ---
    anon = cliente()
    s, h, html = anon('/login')
    assert BIB not in html and 'list-group' not in html, 'login sigue listando usuarios'
    c = h['Set-Cookie']
    assert all(x in c for x in ('biblioteca_session', 'Secure', 'HttpOnly', 'SameSite=Lax')), c
    assert h['X-Frame-Options'] == 'DENY' and h['X-Content-Type-Options'] == 'nosniff'
    ok('login sin lista de usuarios; cookie Secure/HttpOnly/SameSite; cabeceras')
    assert anon('/login', {'correo': BIB, 'clave': BIB_PW})[0] == 400
    assert post(anon, '/login', {'correo': BIB, 'clave': 'incorrecta'}, '/login')[0] == 401
    ok('POST sin CSRF -> 400; contraseña incorrecta -> 401')
    for ruta in ('/admin', '/reportes', '/prestamos/devolver/1', '/estado_cuenta', '/salas', '/recibo/1'):
        assert anon(ruta)[0] == 302, ruta
    ok('anónimo bloqueado en rutas privadas')

    bib, est = entrar(BIB, BIB_PW), entrar(EST, EST_PW)
    assert bib('/admin')[0] == 200 and bib('/reportes')[0] == 200
    for ruta in ('/admin', '/reportes', '/prestamos/devolver/1'):
        assert est(ruta)[0] == 302, ruta
    assert BIB not in est('/estado_cuenta?id_miembro=1')[2] and EST in est('/estado_cuenta?id_miembro=1')[2]
    ok('roles: estudiante sin admin/reportes/devoluciones y solo ve su propio estado de cuenta')

    # --- Reservación de salas ---
    reserva = {'id_sala': 1, 'fecha': MANANA, 'hora_inicio': 9}
    post(est, '/salas/reservar', reserva)
    assert 'Tu reserva' in est(f'/salas?fecha={MANANA}')[2]
    post(bib, '/salas/reservar', reserva)
    assert 'ya está reservado' in bib(f'/salas?fecha={MANANA}')[2], 'choque de horario aceptado'
    ok('reserva creada; mismo bloque rechazado (sin choques)')
    post(bib, '/salas/reservar', {**reserva, 'id_sala': 2})
    ids_bib = set(re.findall(r'/salas/cancelar/(\d+)', bib(f'/salas?fecha={MANANA}')[2]))
    ids_est = set(re.findall(r'/salas/cancelar/(\d+)', est(f'/salas?fecha={MANANA}')[2]))
    ajena = (ids_bib - ids_est).pop()
    post(est, f'/salas/cancelar/{ajena}', {'fecha': MANANA})
    assert 'no se puede cancelar' in est(f'/salas?fecha={MANANA}')[2]
    assert post(est, '/salas/reservar', {**reserva, 'hora_inicio': 6})[0] == 302
    assert 'Bloque inválido' in est('/salas')[2]
    ok('no cancela reservas ajenas; bloque fuera de horario rechazado')

    # --- Préstamo, atraso, multa, bloqueo, cobro y recibo ---
    id_libro = re.search(r'/solicitar/(\d+)', est('/')[2]).group(1)
    post(est, f'/solicitar/{id_libro}', {'fecha_limite': '2099-12-31'}, f'/solicitar/{id_libro}')
    html = est('/mis_prestamos')[2]
    assert '2099-12-31' not in html, 'fecha límite manipulada aceptada'
    id_prestamo = re.search(r'/prestamos/renovar/(\d+)', html).group(1)
    ok(f'préstamo #{id_prestamo} con fecha fijada por el servidor')

    sql(f"UPDATE dbo.Prestamos SET fecha_limite_devolucion = DATEADD(day, -3, CAST(GETDATE() AS DATE)) WHERE id_prestamo = {id_prestamo}")
    post(est, '/salas/reservar', {**reserva, 'id_sala': 3})
    assert 'Reserva bloqueada' in est('/estado_cuenta')[2]
    ok('préstamo vencido bloquea reservas')

    ruta = f'/prestamos/devolver/{id_prestamo}'
    post(bib, ruta, {'observaciones': 'verificacion'}, ruta)
    post(bib, ruta, {'observaciones': 'doble'}, '/admin')
    assert 'ya devuelto' in bib('/admin')[2], 'doble devolución aceptada'
    id_multa = sql(f"SELECT id_multa FROM dbo.Multas WHERE id_prestamo = {id_prestamo}")
    html = est('/estado_cuenta')[2]
    assert id_multa and 'Q 15.00' in html and 'Cuenta bloqueada' in html
    assert post(est, f'/solicitar/{id_libro}', {}, '/salas')[0] == 302 and 'multas pendientes' in est('/estado_cuenta')[2]
    ok(f'devolución con 3 días de atraso -> multa #{id_multa} de Q 15.00; cuenta bloqueada; doble devolución rechazada')

    assert est(f'/recibo/{id_multa}')[0] == 404, 'recibo visible antes de pagar'
    assert post(est, f'/admin/multa/{id_multa}/cobrar', {'id_tipo_pago': 1})[0] == 302
    assert sql(f"SELECT COUNT(*) FROM dbo.Multas WHERE id_multa = {id_multa} AND fecha_pago IS NULL") == '1', 'estudiante cobró'
    s, h, _ = post(bib, f'/admin/multa/{id_multa}/cobrar', {'id_tipo_pago': 1}, '/admin')
    assert s == 302 and h['Location'].endswith(f'/recibo/{id_multa}')
    post(bib, f'/admin/multa/{id_multa}/cobrar', {'id_tipo_pago': 2}, '/admin')
    assert 'ya cobrada' in bib('/admin')[2], 'doble cobro aceptado'
    s, _, html = est(f'/recibo/{id_multa}')
    assert s == 200 and 'Q 15.00' in html and 'Efectivo' in html
    assert est('/recibo/999999')[0] == 404
    ok('solo el bibliotecario cobra; sin doble cobro; recibo visible al dueño tras pagar')
    assert 'Cuenta al día' in est('/estado_cuenta')[2]
    ok('multa pagada desbloquea la cuenta')

    # --- Fuerza bruta (al final: deja la IP bloqueada 15 min) ---
    ataque = cliente()
    estados = [post(ataque, '/login', {'correo': BIB, 'clave': f'x{i}'}, '/login')[0] for i in range(12)]
    assert 429 in estados, estados
    ok(f'fuerza bruta bloqueada tras {estados.index(429)} intentos')
    print('\nTodo OK.')
finally:
    sql(f"""DELETE R FROM dbo.ReservasSala R JOIN dbo.Miembros M ON M.id_miembro = R.id_miembro
              WHERE R.fecha = '{MANANA}' AND M.correo IN (N'{EST}', N'{BIB}') AND R.creada >= DATEADD(hour, -1, SYSDATETIME());
            UPDATE dbo.Miembros SET password_hash = NULL WHERE correo = N'{EST}';""")
    if id_prestamo:
        sql(f"""DELETE FROM dbo.Multas WHERE id_prestamo = {id_prestamo};
                DELETE FROM dbo.Devoluciones WHERE id_prestamo = {id_prestamo};
                UPDATE L SET cantidad_disponible = cantidad_disponible + 1 FROM dbo.Libros L
                  JOIN dbo.Prestamos P ON P.id_libro = L.id_libro WHERE P.id_prestamo = {id_prestamo} AND P.estado <> N'Devuelto';
                DELETE FROM dbo.Prestamos WHERE id_prestamo = {id_prestamo};""")
    print('Limpieza hecha.')

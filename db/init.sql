-- Idempotente: corre en cada `docker compose up`.
SET QUOTED_IDENTIFIER ON;  -- requerido por el índice filtrado (sqlcmd lo deja OFF por defecto)
GO
-- El .bak trae 2 juegos de respaldo; FILE=2 es el más reciente. Requiere SQL Server 2025 (DatabaseVersion 998).
IF DB_ID('Biblioteca') IS NULL
BEGIN
    RESTORE DATABASE Biblioteca FROM DISK = '/backup/biblioteca.bak' WITH FILE = 2,
        MOVE 'Biblioteca'     TO '/var/opt/mssql/data/Biblioteca.mdf',
        MOVE 'Biblioteca_log' TO '/var/opt/mssql/data/Biblioteca_log.ldf';
    ALTER AUTHORIZATION ON DATABASE::Biblioteca TO sa;  -- el dueño original era un usuario Windows inexistente aquí
END
GO

-- Autenticación: hash de contraseña (scrypt vía Werkzeug) y correo único, ya que es el identificador de login.
USE Biblioteca;
IF COL_LENGTH('dbo.Miembros', 'password_hash') IS NULL
    ALTER TABLE dbo.Miembros ADD password_hash NVARCHAR(255) NULL;
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_Miembros_correo')
    CREATE UNIQUE INDEX UX_Miembros_correo ON dbo.Miembros(correo) WHERE correo IS NOT NULL;
GO

-- Tipo de cliente: catálogo con las reglas de préstamo (antes fijas en el código). Miembros.rol apunta aquí.
IF OBJECT_ID('dbo.TiposCliente') IS NULL
BEGIN
    CREATE TABLE dbo.TiposCliente (
        tipo          NVARCHAR(50) PRIMARY KEY,
        max_libros    INT NOT NULL CHECK (max_libros BETWEEN 1 AND 50),
        dias_prestamo INT NOT NULL CHECK (dias_prestamo BETWEEN 1 AND 90)
    );
    INSERT INTO dbo.TiposCliente (tipo, max_libros, dias_prestamo)
    VALUES (N'Estudiante', 3, 7), (N'Docente', 5, 15), (N'Bibliotecario', 10, 30);
END
GO
IF OBJECT_ID('dbo.FK_Miembros_TiposCliente') IS NULL
    ALTER TABLE dbo.Miembros ADD CONSTRAINT FK_Miembros_TiposCliente FOREIGN KEY (rol) REFERENCES dbo.TiposCliente(tipo);
GO

-- Tipo de pago: catálogo para el cobro de multas.
IF OBJECT_ID('dbo.TiposPago') IS NULL
BEGIN
    CREATE TABLE dbo.TiposPago (
        id_tipo_pago INT IDENTITY(1,1) PRIMARY KEY,
        nombre       NVARCHAR(50) NOT NULL UNIQUE
    );
    INSERT INTO dbo.TiposPago (nombre) VALUES (N'Efectivo'), (N'Tarjeta'), (N'Transferencia');
END
GO

-- Multas: se generan al devolver con atraso. Cobrada = tiene pago; su id es el número de recibo.
IF OBJECT_ID('dbo.Multas') IS NULL
    CREATE TABLE dbo.Multas (
        id_multa       INT IDENTITY(1,1) PRIMARY KEY,
        id_prestamo    INT NOT NULL UNIQUE REFERENCES dbo.Prestamos(id_prestamo),
        dias_retraso   INT NOT NULL CHECK (dias_retraso > 0),
        monto          DECIMAL(10,2) NOT NULL CHECK (monto > 0),
        fecha_generada DATE NOT NULL DEFAULT CAST(GETDATE() AS DATE),
        id_tipo_pago   INT NULL REFERENCES dbo.TiposPago(id_tipo_pago),
        fecha_pago     DATETIME2(0) NULL,
        recibido_por   INT NULL REFERENCES dbo.Miembros(id_miembro),
        CONSTRAINT CK_Multas_pago CHECK (
            (fecha_pago IS NULL AND id_tipo_pago IS NULL AND recibido_por IS NULL) OR
            (fecha_pago IS NOT NULL AND id_tipo_pago IS NOT NULL AND recibido_por IS NOT NULL))
    );
GO

-- Salas de estudio grupal (6) y sus reservas en bloques de 2 h (07:00-19:00).
IF OBJECT_ID('dbo.Salas') IS NULL
BEGIN
    CREATE TABLE dbo.Salas (
        id_sala   INT IDENTITY(1,1) PRIMARY KEY,
        nombre    NVARCHAR(100) NOT NULL UNIQUE,
        capacidad INT NOT NULL CHECK (capacidad > 0)
    );
    INSERT INTO dbo.Salas (nombre, capacidad)
    VALUES (N'Sala 1', 6), (N'Sala 2', 6), (N'Sala 3', 6), (N'Sala 4', 6), (N'Sala 5', 6), (N'Sala 6', 6);
END
GO
IF OBJECT_ID('dbo.ReservasSala') IS NULL
    CREATE TABLE dbo.ReservasSala (
        id_reserva  INT IDENTITY(1,1) PRIMARY KEY,
        id_sala     INT NOT NULL REFERENCES dbo.Salas(id_sala),
        id_miembro  INT NOT NULL REFERENCES dbo.Miembros(id_miembro),
        fecha       DATE NOT NULL,
        hora_inicio TINYINT NOT NULL CHECK (hora_inicio IN (7, 9, 11, 13, 15, 17)),
        estado      NVARCHAR(20) NOT NULL DEFAULT N'Activa' CHECK (estado IN (N'Activa', N'Cancelada')),
        creada      DATETIME2(0) NOT NULL DEFAULT SYSDATETIME()
    );
GO
-- Evita choques de horario en la propia base: una sola reserva activa por sala/fecha/bloque.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_ReservasSala_bloque')
    CREATE UNIQUE INDEX UX_ReservasSala_bloque ON dbo.ReservasSala(id_sala, fecha, hora_inicio) WHERE estado = N'Activa';
GO

-- Login de la app con mínimo privilegio (leer/escribir datos; sin DDL, sin sysadmin).
IF SUSER_ID('biblio_app') IS NULL
    CREATE LOGIN biblio_app WITH PASSWORD = '$(APP_DB_PASSWORD)', DEFAULT_DATABASE = Biblioteca;
ELSE
    ALTER LOGIN biblio_app WITH PASSWORD = '$(APP_DB_PASSWORD)';
GO

USE Biblioteca;
IF USER_ID('biblio_app') IS NULL CREATE USER biblio_app FOR LOGIN biblio_app;
ALTER ROLE db_datareader ADD MEMBER biblio_app;
ALTER ROLE db_datawriter ADD MEMBER biblio_app;
GO

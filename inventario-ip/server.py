"""
╔══════════════════════════════════════════════════════╗
║  IP CONTROL — Servidor Local                         ║
║  Backend: Python + Flask + SQLite                    ║
║  Uso: python server.py                               ║
╚══════════════════════════════════════════════════════╝
"""

from flask import Flask, request, jsonify, send_from_directory
from functools import wraps
from datetime import datetime
import sqlite3
import secrets
import socket
import os

# ──────────────────────────────────────────────────────
#  CONFIGURACIÓN
# ──────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = os.path.join(BASE_DIR, 'inventario.db')
PORT     = 5005

app = Flask(__name__, static_folder=BASE_DIR)
app.config['JSON_AS_ASCII'] = False

# Sesiones en memoria: token -> {username, role, displayName}
SESSIONS = {}


# ──────────────────────────────────────────────────────
#  BASE DE DATOS
# ──────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def today():
    return datetime.now().strftime('%Y-%m-%d')


def init_db():
    with get_db() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS usuarios (
                username     TEXT PRIMARY KEY,
                password     TEXT NOT NULL,
                role         TEXT NOT NULL DEFAULT 'consulta',
                display_name TEXT NOT NULL,
                created_at   TEXT NOT NULL,
                active       INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS inventario (
                id             TEXT PRIMARY KEY,
                no             INTEGER,
                ip             TEXT NOT NULL,
                mac            TEXT,
                hostname       TEXT,
                area           TEXT,
                usuario        TEXT,
                marca          TEXT,
                tipo           TEXT,
                so             TEXT,
                asignacion     TEXT,
                procesador     TEXT,
                ram            TEXT,
                disco          TEXT,
                f_asignacion   TEXT,
                f_actualizacion TEXT,
                estado         TEXT,
                observaciones  TEXT
            );
        ''')

        # Usuarios por defecto
        if db.execute('SELECT COUNT(*) FROM usuarios').fetchone()[0] == 0:
            db.execute("INSERT INTO usuarios VALUES (?,?,?,?,?,?)",
                ('admin', 'Admin123!', 'admin', 'Administrador', today(), 1))
            db.execute("INSERT INTO usuarios VALUES (?,?,?,?,?,?)",
                ('consulta', 'Consulta123', 'consulta', 'Usuario Consulta', today(), 1))

        # Registros de ejemplo
        if db.execute('SELECT COUNT(*) FROM inventario').fetchone()[0] == 0:
            seed = [
                ('r1',6,'10.25.24.6','00:26:73:F6:3D:6F','dfw11-prt2-15com','Consejos y Comités','CONSEJOS Y COMITES','RICOH / MP 5055','Fotocopiadora','NO APLICA','Estática','','','','2026-03-20','2026-03-23','Activo',''),
                ('r2',15,'10.25.24.15','A4:C3:F0:11:22:33','PC-RRHH-01','Recursos Humanos','MARIA LOPEZ','HP / ProDesk 400 G6','PC Desktop','Windows 10','Estática','Intel Core i5-9500','8 GB','256 GB SSD','2024-01-10','2025-06-15','Activo','Equipo principal RRHH'),
                ('r3',22,'10.25.24.22','B8:AC:6F:AA:BB:CC','LAPTOP-FIN-02','Finanzas','CARLOS MENDEZ','Lenovo / ThinkPad E15','Laptop','Windows 11','DHCP','Intel Core i7-1165G7','16 GB','512 GB SSD','2024-03-05','2025-09-20','Activo',''),
                ('r4',30,'','','PRN-CONT-01','Contabilidad','','HP / LaserJet Pro M404dn','Impresora','NO APLICA','Estática','','','','2023-08-12','2025-11-01','Activo','Impresora de red contabilidad'),
                ('r5',45,'10.25.24.45','DC:A6:32:CC:DD:EE','SRV-TI-01','TI / Sistemas','ADMIN','Dell / PowerEdge R640','Servidor','Windows Server 2019','Estática','Intel Xeon Silver 4214','64 GB','2 TB RAID','2022-05-20','2026-01-15','Activo','Servidor principal de dominio'),
                ('r6',55,'10.25.24.55','','FCOP-JUR-01','Jurídico','','CANON / imageRUNNER 2625','Fotocopiadora','NO APLICA','Estática','','','','2023-02-14','2025-07-30','En mantenimiento','En revisión técnica'),
                ('r7',67,'10.25.24.67','70:85:C2:11:FF:44','PC-DIR-01','Dirección General','ANA GARCIA','Apple / iMac 24"','PC Desktop','macOS','Estática','Apple M1','8 GB','512 GB SSD','2021-11-03','2026-02-10','Activo',''),
            ]
            # Nota: r4 no tiene IP asignada aún, la dejamos vacía
            for s in seed:
                if s[2]:  # solo si tiene IP
                    db.execute('INSERT INTO inventario VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', s)
                else:
                    db.execute('INSERT INTO inventario VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', s)

        db.commit()
    print("  Base de datos lista:", DB_PATH)


# ──────────────────────────────────────────────────────
#  DECORADORES DE AUTENTICACIÓN
# ──────────────────────────────────────────────────────
def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('X-Token', '')
        if not token or token not in SESSIONS:
            return jsonify({'error': 'No autorizado'}), 401
        request.current_user = SESSIONS[token]
        return f(*args, **kwargs)
    return decorated


def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('X-Token', '')
        if not token or token not in SESSIONS:
            return jsonify({'error': 'No autorizado'}), 401
        user = SESSIONS[token]
        if user['role'] != 'admin':
            return jsonify({'error': 'Acceso denegado — solo administradores'}), 403
        request.current_user = user
        return f(*args, **kwargs)
    return decorated


# ──────────────────────────────────────────────────────
#  RUTAS ESTÁTICAS
# ──────────────────────────────────────────────────────
@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')


# ──────────────────────────────────────────────────────
#  AUTH
# ──────────────────────────────────────────────────────
@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'error': 'Datos incompletos'}), 400

    with get_db() as db:
        user = db.execute(
            'SELECT * FROM usuarios WHERE username=? AND password=? AND active=1',
            (data['username'].strip(), data['password'])
        ).fetchone()

    if not user:
        return jsonify({'error': 'Usuario o contraseña incorrectos'}), 401

    token = secrets.token_hex(32)
    SESSIONS[token] = {
        'username':    user['username'],
        'role':        user['role'],
        'displayName': user['display_name']
    }
    return jsonify({
        'token':       token,
        'username':    user['username'],
        'role':        user['role'],
        'displayName': user['display_name']
    })


@app.route('/api/logout', methods=['POST'])
def logout():
    token = request.headers.get('X-Token', '')
    SESSIONS.pop(token, None)
    return jsonify({'ok': True})


# ──────────────────────────────────────────────────────
#  INVENTARIO
# ──────────────────────────────────────────────────────
@app.route('/api/records', methods=['GET'])
@require_auth
def get_records():
    with get_db() as db:
        rows = db.execute('SELECT * FROM inventario ORDER BY no ASC').fetchall()
    return jsonify([dict(r) for r in rows])


@app.route('/api/records', methods=['POST'])
@require_admin
def create_record():
    data = request.get_json()
    if not data or not data.get('ip'):
        return jsonify({'error': 'La dirección IP es requerida'}), 400

    with get_db() as db:
        dup = db.execute('SELECT id FROM inventario WHERE ip=?', (data['ip'],)).fetchone()
        if dup:
            return jsonify({'error': f"La IP {data['ip']} ya está registrada"}), 400

        db.execute('''
            INSERT INTO inventario VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ''', (
            data.get('id', 'r' + secrets.token_hex(6)),
            data.get('no', 0),
            data['ip'],
            data.get('mac', ''),
            data.get('hostname', ''),
            data.get('area', ''),
            data.get('usuario', ''),
            data.get('marca', ''),
            data.get('tipo', ''),
            data.get('so', ''),
            data.get('asignacion', ''),
            data.get('procesador', ''),
            data.get('ram', ''),
            data.get('disco', ''),
            data.get('f_asignacion', ''),
            data.get('f_actualizacion', today()),
            data.get('estado', 'Activo'),
            data.get('observaciones', '')
        ))
        db.commit()

    return jsonify({'ok': True})


@app.route('/api/records/<record_id>', methods=['PUT'])
@require_admin
def update_record(record_id):
    data = request.get_json()
    if not data or not data.get('ip'):
        return jsonify({'error': 'La dirección IP es requerida'}), 400

    with get_db() as db:
        dup = db.execute(
            'SELECT id FROM inventario WHERE ip=? AND id!=?',
            (data['ip'], record_id)
        ).fetchone()
        if dup:
            return jsonify({'error': f"La IP {data['ip']} ya está asignada a otro registro"}), 400

        db.execute('''
            UPDATE inventario SET
                no=?, ip=?, mac=?, hostname=?, area=?, usuario=?, marca=?, tipo=?,
                so=?, asignacion=?, procesador=?, ram=?, disco=?,
                f_asignacion=?, f_actualizacion=?, estado=?, observaciones=?
            WHERE id=?
        ''', (
            data.get('no', 0),
            data['ip'],
            data.get('mac', ''),
            data.get('hostname', ''),
            data.get('area', ''),
            data.get('usuario', ''),
            data.get('marca', ''),
            data.get('tipo', ''),
            data.get('so', ''),
            data.get('asignacion', ''),
            data.get('procesador', ''),
            data.get('ram', ''),
            data.get('disco', ''),
            data.get('f_asignacion', ''),
            data.get('f_actualizacion', today()),
            data.get('estado', 'Activo'),
            data.get('observaciones', ''),
            record_id
        ))
        db.commit()

    return jsonify({'ok': True})


@app.route('/api/records/<record_id>', methods=['DELETE'])
@require_admin
def delete_record(record_id):
    with get_db() as db:
        db.execute('DELETE FROM inventario WHERE id=?', (record_id,))
        db.commit()
    return jsonify({'ok': True})


# ──────────────────────────────────────────────────────
#  USUARIOS
# ──────────────────────────────────────────────────────
@app.route('/api/users', methods=['GET'])
@require_admin
def get_users():
    with get_db() as db:
        rows = db.execute('SELECT * FROM usuarios ORDER BY created_at').fetchall()
    return jsonify([{
        'username':    r['username'],
        'role':        r['role'],
        'displayName': r['display_name'],
        'createdAt':   r['created_at'],
        'active':      bool(r['active'])
    } for r in rows])


@app.route('/api/users', methods=['POST'])
@require_admin
def create_user():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'error': 'Usuario y contraseña son obligatorios'}), 400
    if len(data['password']) < 6:
        return jsonify({'error': 'La contraseña debe tener al menos 6 caracteres'}), 400

    with get_db() as db:
        if db.execute('SELECT username FROM usuarios WHERE username=?', (data['username'],)).fetchone():
            return jsonify({'error': 'Ese nombre de usuario ya existe'}), 400
        db.execute('INSERT INTO usuarios VALUES (?,?,?,?,?,?)', (
            data['username'].lower().strip(),
            data['password'],
            data.get('role', 'consulta'),
            data.get('displayName', data['username']),
            today(),
            1 if data.get('active', True) else 0
        ))
        db.commit()

    return jsonify({'ok': True})


@app.route('/api/users/<username>', methods=['PUT'])
@require_admin
def update_user(username):
    data = request.get_json()
    with get_db() as db:
        if data.get('password'):
            if len(data['password']) < 6:
                return jsonify({'error': 'La contraseña debe tener al menos 6 caracteres'}), 400
            db.execute(
                'UPDATE usuarios SET display_name=?, role=?, active=?, password=? WHERE username=?',
                (data.get('displayName', username), data.get('role', 'consulta'),
                 1 if data.get('active', True) else 0, data['password'], username)
            )
        else:
            db.execute(
                'UPDATE usuarios SET display_name=?, role=?, active=? WHERE username=?',
                (data.get('displayName', username), data.get('role', 'consulta'),
                 1 if data.get('active', True) else 0, username)
            )
        db.commit()

    return jsonify({'ok': True})


@app.route('/api/users/<username>/toggle', methods=['POST'])
@require_admin
def toggle_user(username):
    with get_db() as db:
        user = db.execute('SELECT active FROM usuarios WHERE username=?', (username,)).fetchone()
        if not user:
            return jsonify({'error': 'Usuario no encontrado'}), 404
        new_active = 0 if user['active'] else 1
        db.execute('UPDATE usuarios SET active=? WHERE username=?', (new_active, username))
        db.commit()
    return jsonify({'ok': True, 'active': bool(new_active)})


@app.route('/api/change-password', methods=['POST'])
@require_auth
def change_password():
    data = request.get_json()
    user = request.current_user

    with get_db() as db:
        u = db.execute('SELECT password FROM usuarios WHERE username=?', (user['username'],)).fetchone()
        if not u or u['password'] != data.get('oldPassword', ''):
            return jsonify({'error': 'Contraseña actual incorrecta'}), 400
        if len(data.get('newPassword', '')) < 6:
            return jsonify({'error': 'La nueva contraseña debe tener al menos 6 caracteres'}), 400
        db.execute('UPDATE usuarios SET password=? WHERE username=?',
                   (data['newPassword'], user['username']))
        db.commit()

    return jsonify({'ok': True})


# ──────────────────────────────────────────────────────
#  INICIO
# ──────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()

    # Detectar IP local
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = '127.0.0.1'

    print()
    print('=' * 54)
    print('  📋  IP CONTROL — Servidor iniciado correctamente')
    print('=' * 54)
    print(f'  Acceso local  →  http://localhost:{PORT}')
    print(f'  Acceso en red →  http://{local_ip}:{PORT}')
    print(f'  Vía Nginx     →  http://localhost/inventario-ip/')
    print()
    print('  Comparte la dirección "Acceso en red" con los')
    print('  demás usuarios de tu red local.')
    print()
    print('  Credenciales iniciales:')
    print('    admin    /  Admin123!')
    print('    consulta /  Consulta123')
    print('=' * 54)
    print('  Presiona Ctrl+C para detener el servidor')
    print()

    app.run(host='0.0.0.0', port=PORT, debug=False)

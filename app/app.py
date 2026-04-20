from flask import Flask, request, render_template_string
from datetime import datetime
import os

app = Flask(__name__)

LOG_FILE = "/var/log/user_access.log"
LOG_HEADER = "timestamp,nombre,email,ip\n"


def ensure_log_file():
    try:
        if not os.path.exists(LOG_FILE):
            with open(LOG_FILE, "w", encoding="utf-8") as f:
                f.write(LOG_HEADER)
            return

        with open(LOG_FILE, "r+", encoding="utf-8") as f:
            content = f.read()
            if not content:
                f.write(LOG_HEADER)
            elif not content.startswith(LOG_HEADER.strip()):
                f.seek(0, 0)
                f.write(LOG_HEADER + content)

    except PermissionError:
        print("Error: permisos insuficientes para acceder al log.")
    except FileNotFoundError:
        print("Error: fichero de log no encontrado.")
    except Exception as e:
        print(f"Error asegurando log: {e}")


def parse_dn(dn):
    """
    Convierte algo como:
    emailAddress=super@x,CN=Superusuario,OU=Admin,O=MiPKI,...
    en un diccionario.
    """
    data = {}
    if not dn:
        return data

    parts = [p.strip() for p in dn.split(",")]
    for part in parts:
        if "=" in part:
            k, v = part.split("=", 1)
            data[k.strip()] = v.strip()
    return data


def log_access(nombre, email, ip):
    ensure_log_file()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{timestamp},{nombre},{email},{ip}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception as e:
        print(f"Error escribiendo log: {e}")


@app.route("/")
def index():
    verify = request.headers.get("X-SSL-Client-Verify", "")
    dn = request.headers.get("X-SSL-Client-S-DN", "")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    if verify != "SUCCESS":
        return "Acceso denegado: certificado no verificado.", 403

    dn_data = parse_dn(dn)
    nombre = dn_data.get("CN", "Desconocido")
    email = dn_data.get("emailAddress", "Sin email")

    log_access(nombre, email, ip)

    html = """
    <html>
    <head>
        <meta charset="utf-8">
        <title>Inicio</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f8f9fa; }
            .card {
                background: white; padding: 20px; border-radius: 10px;
                box-shadow: 0 2px 8px rgba(0,0,0,0.1); max-width: 700px;
            }
            h1 { color: #2c3e50; }
            p { margin: 8px 0; }
        </style>
    </head>
    <body>
        <div class="card">
            <h1>Acceso autenticado</h1>
            <p><strong>Nombre:</strong> {{ nombre }}</p>
            <p><strong>Email:</strong> {{ email }}</p>
            <p><strong>IP:</strong> {{ ip }}</p>
            <p><strong>Fecha/hora:</strong> {{ fecha }}</p>
            <p>Has accedido mediante un certificado emitido por la CA del sistema.</p>
        </div>
    </body>
    </html>
    """
    return render_template_string(
        html,
        nombre=nombre,
        email=email,
        ip=ip,
        fecha=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )


@app.route("/admin")
def admin():
    verify = request.headers.get("X-SSL-Client-Verify", "")
    dn = request.headers.get("X-SSL-Client-S-DN", "")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    if verify != "SUCCESS":
        return "Acceso denegado: certificado no verificado.", 403

    dn_data = parse_dn(dn)
    if dn_data.get("CN") != "Superusuario":
        return "Acceso denegado: no eres superusuario.", 403

    nombre_admin = dn_data.get("CN", "Desconocido")
    email_admin = dn_data.get("emailAddress", "Sin email")

    # Registrar también el acceso al panel admin
    log_access(nombre_admin, email_admin, ip)

    rows = []
    try:
        ensure_log_file()
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()

        for line in lines[1:]:  # saltar cabecera
            line = line.strip()
            if not line:
                continue

            parts = line.split(",")
            if len(parts) != 4:
                print(f"Línea mal formateada ignorada: {line}")
                continue

            timestamp, nombre, email, ip_line = parts
            rows.append({
                "timestamp": timestamp,
                "nombre": nombre,
                "email": email,
                "ip": ip_line
            })

        rows.sort(key=lambda x: x["timestamp"], reverse=True)

        filtro = request.args.get("q", "").strip().lower()
        if filtro:
            rows = [
                r for r in rows
                if filtro in r["nombre"].lower() or filtro in r["email"].lower()
            ]

    except Exception as e:
        return f"Error leyendo el log: {e}", 500

    total_accesos = len(rows)
    usuarios_distintos = len(set((r["nombre"], r["email"]) for r in rows))

    html = """
    <html>
    <head>
        <meta charset="utf-8">
        <title>Panel admin</title>
        <style>
            body {
                font-family: Arial, sans-serif;
                margin: 40px;
                background: #f4f6f8;
            }
            h1 {
                color: #1f2d3d;
                margin-bottom: 24px;
            }
            .stats {
                background: white;
                padding: 18px;
                margin-bottom: 20px;
                border-radius: 10px;
                box-shadow: 0 2px 6px rgba(0,0,0,0.08);
            }
            table {
                width: 100%;
                border-collapse: collapse;
                background: white;
                box-shadow: 0 2px 6px rgba(0,0,0,0.08);
                border-radius: 10px;
                overflow: hidden;
            }
            th, td {
                padding: 12px;
                border: 1px solid #ddd;
                text-align: left;
            }
            th {
                background: #dfe6e9;
            }
            tr:nth-child(even) {
                background: #f9f9f9;
            }
        </style>
    </head>
    <body>
        <h1>Panel de administración – Accesos autenticados</h1>

        <div class="stats">
            <p><strong>Total de accesos:</strong> {{ total_accesos }}</p>
            <p><strong>Usuarios distintos:</strong> {{ usuarios_distintos }}</p>
        </div>

        <form method="get" style="margin-bottom: 20px;">
            <input
                type="text"
                name="q"
                placeholder="Filtrar por nombre o email"
                value="{{ filtro }}"
                style="padding: 10px; width: 280px; border: 1px solid #ccc; border-radius: 6px;"
            >
            <button
                type="submit"
                style="padding: 10px 14px; border: none; border-radius: 6px; background: #2c3e50; color: white; cursor: pointer;"
            >
                Buscar
            </button>
            <button
                type="button"
                onclick="window.location.href='/admin'"
                style="padding: 10px 14px; border: none; border-radius: 6px; background: #7f8c8d; color: white; cursor: pointer;"
            >
                Limpiar
            </button>
        </form>

        <button
            type="button"
            onclick="window.location.reload()"
            style="padding: 10px 14px; border: none; border-radius: 6px; background: #27ae60; color: white; cursor: pointer; margin-bottom: 20px;"
        >
            Actualizar
        </button>

        <table>
            <thead>
                <tr>
                    <th>Fecha/Hora</th>
                    <th>Nombre</th>
                    <th>Email</th>
                    <th>IP</th>
                </tr>
            </thead>
            <tbody>
                {% if rows %}
                    {% for r in rows %}
                    <tr>
                        <td>{{ r.timestamp }}</td>
                        <td>{{ r.nombre }}</td>
                        <td>{{ r.email }}</td>
                        <td>{{ r.ip }}</td>
                    </tr>
                    {% endfor %}
                {% else %}
                    <tr>
                        <td colspan="4">No hay accesos que coincidan con el filtro.</td>
                    </tr>
                {% endif %}
            </tbody>
        </table>
    </body>
    </html>
    """
    return render_template_string(
        html,
        total_accesos=total_accesos,
        usuarios_distintos=usuarios_distintos,
        rows=rows,
        filtro=request.args.get("q", "").strip()
    )


if __name__ == "__main__":
    ensure_log_file()
    app.run(host="127.0.0.1", port=5000, debug=True)

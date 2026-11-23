# hello-users

Ejemplo minimalista usando únicamente los módulos **`z_server`** (HTTP core), **`z_server_db`** (SQLite) y **`z_server_users`** (Argon2id + sesiones).

Al iniciar, crea el usuario `admin` con contraseña `1234` y sirve una interfaz HTML/CSS/JS en `http://127.0.0.1:9000` que al autenticarse muestra `<h1>hello admin</h1>`.

## Ejecutar

```bash
cd examples/hello-users
zig build run
```

## Endpoints

- `GET /` — Página de login minimalista (HTML + CSS + JS).
- `POST /api/login` — Autentica `{ "username": "admin", "password": "1234" }` y devuelve `{ "session_id", "expires_at" }`.
- `GET /api/me` — Valida `Authorization: Bearer <session_id>` (devuelve `401` si no hay sesión válida).
- `POST /api/logout` — Revoca la sesión activa.

from annotated_types import T
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import mysql.connector

import os
import hmac
import hashlib
import base64

import uvicorn


app = FastAPI(title="OMR API con usuario por ID (corregido)")

# Allow CORS from anywhere (useful for development/testing). In production
# restrict origins appropriately.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Token auth notes:
# - A shared secret is read from the AUTH_SECRET environment variable (default: "dev-secret").
# - Login returns a token in the form "<user_id>:<signature>" where signature is
#   a urlsafe-base64 HMAC-SHA256 of the user id using the shared secret.
# - Protected endpoints require an Authorization header: "Bearer <token>".
#   The token is validated and the user_id inside it must match the user_id being accessed/used.

# --------------------------
# Configuración de conexión
# --------------------------
def get_db():
    return mysql.connector.connect(
        host="db    ",
        user="root",
        password="example",
        database="omr"
    )

# --------------------------
# Modelos de entrada
# --------------------------
class LoginRequest(BaseModel):
    username: str
    password: str

class CityCreate(BaseModel):
    name: str

class TreeCreate(BaseModel):
    name: str
    latin_name: str
    # photo contains a base64-encoded image content (string)
    photo: str
    city_id: int

class UserCreate(BaseModel):
    username: str
    password: str

class LoginResponse(BaseModel):
    user_id: int
    token: str
class CityResponse(BaseModel):
    id: int
    name: str
class CitiesResponse(BaseModel):
    cities: list[CityResponse]

class TreeResponse(BaseModel):
    id: int
    name: str
    latin_name: str
    photo: str
    city_id: int

class TreesResponse(BaseModel):
    trees: list[TreeResponse]

class AllTreesResponse(BaseModel):
    trees: list[TreeResponse]
# --------------------------
# Endpoints
# --------------------------

@app.post("/login")
def login(data: LoginRequest) -> LoginResponse:
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT id FROM users WHERE username=%s AND password=%s", (data.username, data.password))
    user = cursor.fetchone()
    cursor.close()
    db.close()

    if not user:
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")

    # Build a simple HMAC-based token: "<user_id>:<sig>"
    secret = os.getenv("AUTH_SECRET", "dev-secret")
    uid = str(user["id"]).encode()
    sig = hmac.new(secret.encode(), uid, hashlib.sha256).digest()
    b64sig = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    token = f"{user['id']}:{b64sig}"

    return {"user_id": user["id"], "token": token}


def _verify_token_format(token: str):
    # Expecting <user_id>:<sig>
    if ":" not in token:
        return None
    uid_str, sig = token.split(":", 1)
    if not uid_str.isdigit() or not sig:
        return None
    return int(uid_str), sig


def require_token(authorization: str | None = Header(None)) -> int:
    """Dependency to require a valid bearer token. Returns the authenticated user_id."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Authorization header missing")
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid Authorization header format")
    token = parts[1]
    parsed = _verify_token_format(token)
    if not parsed:
        raise HTTPException(status_code=401, detail="Invalid token format")
    uid, sig = parsed

    secret = os.getenv("AUTH_SECRET", "dev-secret")
    expected = hmac.new(secret.encode(), str(uid).encode(), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected).decode().rstrip("=")

    if not hmac.compare_digest(expected_b64, sig):
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    return uid


@app.get("/cities")
def get_cities(token_user: int = Depends(require_token)) -> CitiesResponse:
    """
    Lista las ciudades que pertenecen al usuario.
    """
    if not(token_user):
        raise HTTPException(status_code=403, detail="Token user does not match user_id")
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT id, name FROM cities WHERE user_id = %s", (token_user,))
    cities = cursor.fetchall()
    cursor.close()
    db.close()
    return {"cities": cities}


@app.post("/cities")
def add_city(city:CityCreate, token_user: int = Depends(require_token)):
    """
    Crea una ciudad asociada al usuario. Necesario token valido, mediante header Authorization con Bearer token.
    headers={"Authorization": "Bearer " + token"}
    """
    # Ensure token user matches the user_id provided in body
    if not(token_user):
        raise HTTPException(status_code=403, detail="Token user does not match user_id")
    db = get_db()
    cursor = db.cursor()
    # Validar usuario
    cursor.execute("SELECT id FROM users WHERE id=%s", (token_user,))
    user = cursor.fetchone()
    if not user:
        cursor.close()
        db.close()
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    try:
        cursor.execute("INSERT INTO cities (name, user_id) VALUES (%s, %s)", (city.name, token_user))
        db.commit()
    except mysql.connector.IntegrityError:
        # Puede deberse a una restricción UNIQUE en la BD
        cursor.close()
        db.close()
        raise HTTPException(status_code=400, detail="La ciudad ya existe o violación de integridad")
    finally:
        cursor.close()
        db.close()

    return {"message": "Ciudad agregada correctamente"}

@app.get("/trees/")
def get_all_trees(token_user: int = Depends(require_token))->AllTreesResponse:
    """
    Lista todos los árboles de todas las ciudades que pertenecen al usuario.Necesario token valido, mediante header Authorization con Bearer token.
    headers={"Authorization": "Bearer " + token"}

    """
    db = get_db()
    cursor = db.cursor(dictionary=True)

    cursor.execute("""
        SELECT t.id, t.name, t.latin_name, t.photo, c.id AS city_id, c.name AS city_name
        FROM trees t
        JOIN cities c ON t.city_id = c.id
        WHERE c.user_id = %s
    """, (token_user,))
    trees = cursor.fetchall()
    cursor.close()
    db.close()

    return {"trees": trees}

@app.get("/city/{city_id}")
def get_city(city_id: int, token_user: int = Depends(require_token))->CityResponse:
    """
    Obtener detalles de una ciudad por su ID.Necesario token valido, mediante header Authorization con Bearer token.
    headers={"Authorization": "Bearer " + token"}
    """
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT id, name, user_id FROM cities WHERE id = %s", (city_id,))
    city = cursor.fetchone()
    cursor.close()
    db.close()

    if not city:
        raise HTTPException(status_code=404, detail="Ciudad no encontrada")

    # Ensure the authenticated user owns the city
    if city["user_id"] != token_user:
        raise HTTPException(status_code=403, detail="No autorizado para ver esta ciudad")

    return {"city": CityResponse(**city)}   

@app.get("/trees/{city_id}")
def get_trees(city_id:int, token_user: int = Depends(require_token))->TreesResponse:
    """
    Lista árboles de una ciudad, pero sólo si la ciudad pertenece al usuario.Necesario token valido, mediante header Authorization con Bearer token.
    headers={"Authorization": "Bearer " + token"}
    """
    db = get_db()
    cursor = db.cursor(dictionary=True)

    # Ensure token belongs to the requested user
    if not(token_user):
        raise HTTPException(status_code=403, detail="Token user does not match user_id")

    # Comprobar que la ciudad pertenece al usuario
    cursor.execute("SELECT id FROM cities WHERE id=%s AND user_id=%s", (city_id, token_user))
    city = cursor.fetchone()
    if not city:
        cursor.close()
        db.close()
        raise HTTPException(status_code=404, detail="Ciudad no encontrada o no pertenece al usuario")

    cursor.execute(
        "SELECT id, name, latin_name, photo FROM trees WHERE city_id = %s",
        (city_id,)
    )
    trees = cursor.fetchall()
    cursor.close()
    db.close()

    return {"trees": trees}


@app.post("/trees")
def add_tree(tree: TreeCreate, token_user: int = Depends(require_token)):
    """
    Añadir un árbol a una ciudad (la ciudad debe pertenecer al mismo usuario).Necesario token valido, mediante header Authorization con Bearer token.
    headers={"Authorization": "Bearer " + token"}
    """
    # Ensure token user matches user in body
    if not(token_user):
        raise HTTPException(status_code=403, detail="Token user does not match user_id")
    db = get_db()
    cursor = db.cursor()

    # Validar ciudad y usuario
    cursor.execute("SELECT id FROM cities WHERE id=%s AND user_id=%s", (tree.city_id, token_user))
    city = cursor.fetchone()
    if not city:
        cursor.close()
        db.close()
        raise HTTPException(status_code=404, detail="Ciudad no encontrada o no pertenece al usuario")

    cursor.execute(
        "INSERT INTO trees (name, latin_name, photo, city_id) VALUES (%s, %s, %s, %s)",
        (tree.name, tree.latin_name, tree.photo, tree.city_id)
    )
    db.commit()
    cursor.close()
    db.close()
    return {"message": "Árbol agregado correctamente"}


@app.post("/users")
def add_user(user: UserCreate):
    """
    Crear usuario. Devuelve mensaje de confirmación.
    """
    db = get_db()
    cursor = db.cursor()
    try:
        cursor.execute("INSERT INTO users (username, password) VALUES (%s, %s)", (user.username, user.password))
        db.commit()
        new_id = cursor.lastrowid
    except mysql.connector.IntegrityError:
        cursor.close()
        db.close()
        raise HTTPException(status_code=400, detail="El usuario ya existe")
    finally:
        cursor.close()
        db.close()

    return {"message": "Usuario creado correctamente", "user_id": new_id}

# --------------------------
# Fake endpoints (no authentication) - return fixed/sample data for testing
# --------------------------


@app.post("/fake/login")
def fake_login(data: LoginRequest) -> LoginResponse:
    """Return a fixed token for testing (no auth required)."""
    return {"user_id": 1, "token": "1:fake-signature"}


@app.get("/fake/cities")
def fake_get_cities() -> CitiesResponse:
    """Return a fixed list of cities."""
    return {"cities": [{"id": 1, "name": "Fake City"}, {"id": 2, "name": "Otra Ciudad"}]}


@app.post("/fake/cities")
def fake_add_city(city: CityCreate):
    """Pretend to create a city and return a fixed response."""
    return {"message": "Ciudad agregada correctamente (fake)", "city": {"id": 99, "name": city.name}}


@app.get("/fake/trees/all")
def fake_get_all_trees() -> AllTreesResponse:
    """Return a fixed list of all trees for a user."""
    sample_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAUA"  # truncated sample base64
    return {"trees": [{"id": 1, "name": "Carballo", "latin_name": "Quercus robur", "photo": sample_b64, "city_id": 1},
                        {"id": 2, "name": "Pino", "latin_name": "Pinus sylvestris", "photo": sample_b64, "city_id": 2}]}


@app.get("/fake/city/{city_id}")
def fake_get_city(city_id: int) -> dict:
    """Return fixed city details."""
    return {"city": {"id": city_id, "name": "Fake City", "user_id": 1}}


@app.get("/fake/trees/{city_id}")
def fake_get_trees(city_id: int, user_id: int | None = None) -> TreesResponse:
    """Return fixed trees for a city."""
    sample_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAUA"
    return {"trees": [{"id": 1, "name": "Roble", "latin_name": "Quercus", "photo": sample_b64, "city_id": city_id}]}


@app.post("/fake/trees")
def fake_add_tree(tree: TreeCreate):
    """Pretend to add a tree and return fixed response."""
    return {"message": "Árbol agregado correctamente (fake)", "tree": {"id": 123, "name": tree.name, "latin_name": tree.latin_name, "photo": tree.photo, "city_id": tree.city_id}}


@app.post("/fake/users")
def fake_add_user(user: UserCreate):
    """Pretend to create a user and return fixed response."""
    return {"message": "Usuario creado correctamente (fake)", "user_id": 42}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8001)
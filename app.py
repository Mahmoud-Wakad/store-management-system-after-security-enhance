
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from functools import wraps
import sqlite3
import bcrypt
import jwt
import datetime
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'store.db')
SECRET_KEY = os.environ.get('STORE_PROJECT_SECRET', 'ns_project_secret_key_2024')

ROLE_PERMISSIONS = {
    'admin': [
        'view_all_products',
        'create_product',
        'edit_product',
        'delete_product',
        'manage_users'
    ],
    'manager': [
        'view_all_products',
        'create_product',
        'edit_product',
        'delete_product'
    ],
    'staff': [
        'view_own_products',
        'create_product',
        'edit_product',
        'delete_product'
    ],
}

app = Flask(__name__, static_folder='static', template_folder='templates')
CORS(app)

def connect_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def normalize_permissions(value):
    if not value:
        return []
    if isinstance(value, list):
        items = value
    else:
        items = str(value).replace('\\n', ',').replace(';', ',').split(',')
    return sorted({item.strip() for item in items if item and item.strip()})

def permissions_for_role(role):
    return ROLE_PERMISSIONS.get(role, [])

def ensure_column(conn, table, column, ddl):
    cur = conn.cursor()
    cur.execute(f'PRAGMA table_info({table})')
    columns = [row['name'] for row in cur.fetchall()]
    if column not in columns:
        cur.execute(f'ALTER TABLE {table} ADD COLUMN {column} {ddl}')

def init_db():
    conn = connect_db()
    c = conn.cursor()

    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'staff',
            permissions TEXT NOT NULL DEFAULT ''
        )
    ''')

    c.execute('''
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT,
            price REAL,
            description TEXT,
            user_id INTEGER,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')

    ensure_column(conn, 'users', 'role', "TEXT NOT NULL DEFAULT 'staff'")
    ensure_column(conn, 'users', 'permissions', "TEXT NOT NULL DEFAULT ''")

    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = 'admin'")
    admin = cur.fetchone()
    if not admin:
        admin_password = bcrypt.hashpw(b'Admin@123', bcrypt.gensalt()).decode('utf-8')
        cur.execute(
            'INSERT INTO users (username, password, role, permissions) VALUES (?, ?, ?, ?)',
            ('admin', admin_password, 'admin', '')
        )

    conn.commit()
    conn.close()

def get_user_by_id(user_id):
    conn = connect_db()
    c = conn.cursor()
    c.execute('SELECT id, username, password, role, permissions FROM users WHERE id = ?', (user_id,))
    row = c.fetchone()
    conn.close()
    return row

def get_user_by_username(username):
    conn = connect_db()
    c = conn.cursor()
    c.execute('SELECT id, username, password, role, permissions FROM users WHERE username = ?', (username,))
    row = c.fetchone()
    conn.close()
    return row

def public_user(row):
    return {
        'id': row['id'],
        'username': row['username'],
        'role': row['role'],
        'permissions': normalize_permissions(row['permissions']),
    }

def issue_token(row):
    payload = {
        'user_id': row['id'],
        'username': row['username'],
        'role': row['role'],
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm='HS256')

def verify_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def get_current_user():
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return None
    token = auth_header.split(' ', 1)[1].strip()
    payload = verify_token(token)
    if not payload:
        return None
    row = get_user_by_id(payload['user_id'])
    if not row:
        return None
    return row

def current_permissions(row):
    perms = set(permissions_for_role(row['role']))
    perms.update(normalize_permissions(row['permissions']))
    return perms

def has_permission(row, permission):
    return permission in current_permissions(row)

def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify({'error': 'Unauthorized. Please login first.'}), 401
        request.current_user = user
        return fn(*args, **kwargs)
    return wrapper

def require_permission(permission):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                return jsonify({'error': 'Unauthorized. Please login first.'}), 401
            if not has_permission(user, permission):
                return jsonify({'error': 'Forbidden. Missing permission: ' + permission}), 403
            request.current_user = user
            return fn(*args, **kwargs)
        return wrapper
    return decorator

def product_to_dict(row):
    return {
        'id': row['id'],
        'name': row['name'],
        'category': row['category'],
        'price': row['price'],
        'description': row['description'],
        'user_id': row['user_id'],
        'owner_username': row['owner_username'] if 'owner_username' in row.keys() else None,
    }

def can_manage_product(user, owner_id):
    return has_permission(user, 'view_all_products') or user['id'] == owner_id

@app.route('/')
def index():
    return send_from_directory('templates', 'index.html')

@app.route('/login')
def login_page():
    return send_from_directory('templates', 'login.html')

@app.route('/register')
def register_page():
    return send_from_directory('templates', 'register.html')

@app.route('/api/me', methods=['GET'])
@require_auth
def me():
    return jsonify({'user': public_user(request.current_user), 'permissions': sorted(current_permissions(request.current_user))}), 200

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400

    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    try:
        conn = connect_db()
        c = conn.cursor()
        c.execute(
            'INSERT INTO users (username, password, role, permissions) VALUES (?, ?, ?, ?)',
            (username, hashed_password, 'staff', '')
        )
        conn.commit()
        user_id = c.lastrowid
        conn.close()

        user = get_user_by_id(user_id)
        token = issue_token(user)
        return jsonify({
            'message': 'User registered successfully',
            'token': token,
            'user': public_user(user)
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username already exists'}), 409

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    user = get_user_by_username(username)
    if not user:
        return jsonify({'error': 'Invalid username or password'}), 401

    if not bcrypt.checkpw(password.encode('utf-8'), user['password'].encode('utf-8')):
        return jsonify({'error': 'Invalid username or password'}), 401

    token = issue_token(user)
    return jsonify({
        'message': 'Login successful',
        'token': token,
        'user': public_user(user)
    }), 200

@app.route('/api/products', methods=['GET'])
@require_auth
def get_products():
    user = request.current_user
    conn = connect_db()
    c = conn.cursor()

    if has_permission(user, 'view_all_products'):
        c.execute('''
            SELECT products.id, products.name, products.category, products.price, products.description,
                   products.user_id, users.username AS owner_username
            FROM products
            LEFT JOIN users ON users.id = products.user_id
            ORDER BY products.id DESC
        ''')
    else:
        c.execute('''
            SELECT products.id, products.name, products.category, products.price, products.description,
                   products.user_id, users.username AS owner_username
            FROM products
            LEFT JOIN users ON users.id = products.user_id
            WHERE products.user_id = ?
            ORDER BY products.id DESC
        ''', (user['id'],))

    rows = c.fetchall()
    conn.close()
    return jsonify([product_to_dict(row) for row in rows]), 200

@app.route('/api/products', methods=['POST'])
@require_permission('create_product')
def add_product():
    user = request.current_user
    data = request.get_json(silent=True) or {}
    name = data.get('name', '').strip()
    category = data.get('category', '').strip()
    price = float(data.get('price', 0) or 0)
    description = data.get('description', '').strip()

    if not name:
        return jsonify({'error': 'Product name is required'}), 400

    conn = connect_db()
    c = conn.cursor()
    c.execute(
        'INSERT INTO products (name, category, price, description, user_id) VALUES (?, ?, ?, ?, ?)',
        (name, category, price, description, user['id'])
    )
    conn.commit()
    product_id = c.lastrowid
    conn.close()

    return jsonify({
        'id': product_id,
        'name': name,
        'category': category,
        'price': price,
        'description': description,
        'user_id': user['id'],
        'owner_username': user['username'],
    }), 201

@app.route('/api/products/<int:product_id>', methods=['PUT'])
@require_permission('edit_product')
def update_product(product_id):
    user = request.current_user
    data = request.get_json(silent=True) or {}
    name = data.get('name', '').strip()
    category = data.get('category', '').strip()
    price = float(data.get('price', 0) or 0)
    description = data.get('description', '').strip()

    conn = connect_db()
    c = conn.cursor()
    c.execute('SELECT id, user_id FROM products WHERE id = ?', (product_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return jsonify({'error': 'Product not found'}), 404

    if not can_manage_product(user, row['user_id']):
        conn.close()
        return jsonify({'error': 'Forbidden. You can only edit your own products.'}), 403

    c.execute(
        'UPDATE products SET name = ?, category = ?, price = ?, description = ? WHERE id = ?',
        (name or '', category, price, description, product_id)
    )
    conn.commit()
    conn.close()

    return jsonify({'message': 'Product updated successfully'}), 200

@app.route('/api/products/<int:product_id>', methods=['DELETE'])
@require_permission('delete_product')
def delete_product(product_id):
    user = request.current_user
    conn = connect_db()
    c = conn.cursor()
    c.execute('SELECT id, user_id FROM products WHERE id = ?', (product_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return jsonify({'error': 'Product not found'}), 404

    if not can_manage_product(user, row['user_id']):
        conn.close()
        return jsonify({'error': 'Forbidden. You can only delete your own products.'}), 403

    c.execute('DELETE FROM products WHERE id = ?', (product_id,))
    conn.commit()
    conn.close()

    return jsonify({'message': 'Product deleted successfully'}), 200

@app.route('/api/users', methods=['GET'])
@require_permission('manage_users')
def list_users():
    conn = connect_db()
    c = conn.cursor()
    c.execute('SELECT id, username, role, permissions FROM users ORDER BY id ASC')
    rows = c.fetchall()
    conn.close()
    return jsonify([public_user(row) for row in rows]), 200

@app.route('/api/users/<int:user_id>/role', methods=['PUT'])
@require_permission('manage_users')
def update_user_role(user_id):
    data = request.get_json(silent=True) or {}
    role = data.get('role', '').strip()
    permissions = normalize_permissions(data.get('permissions', []))

    if role not in ROLE_PERMISSIONS:
        return jsonify({'error': 'Invalid role'}), 400

    conn = connect_db()
    c = conn.cursor()
    c.execute('SELECT id FROM users WHERE id = ?', (user_id,))
    if not c.fetchone():
        conn.close()
        return jsonify({'error': 'User not found'}), 404

    c.execute('UPDATE users SET role = ?, permissions = ? WHERE id = ?', (role, ','.join(permissions), user_id))
    conn.commit()
    conn.close()

    return jsonify({
        'message': 'Role updated successfully',
        'user_id': user_id,
        'role': role,
        'permissions': permissions,
    }), 200

if __name__ == '__main__':
    init_db()
    print('Database initialized')
    print('Server running at http://127.0.0.1:5000')
    app.run(debug=True)



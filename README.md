# Moleculer JWT SaaS Starter

A tiny Moleculer starter for a SaaS dashboard with JWT authentication, user management, and role-based access control.

## Features

- **JWT Authentication**: Secure token-based authentication
- **Role-Based Access Control**: Admin and user roles
- **Bootstrap Admin**: First user becomes admin automatically
- **Rate Limiting**: Built-in protection against brute-force attacks
- **MariaDB Integration**: Persistent storage with Sequelize ORM

## Quick Start

### 1. Install Dependencies

```bash
npm install
```

### 2. Start MariaDB Container

```bash
docker-compose up -d mariadb
```

### 3. Start the Server

```bash
npx moleculer-runner --hot services/*.service.js
```

The server will start on `http://localhost:3000`

### 4. Test the API

#### Bootstrap: Create First Admin
```bash
curl -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"owner@example.com","password":"ChangeMe123"}'
```

#### Login as Admin
```bash
ADMIN_TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"owner@example.com","password":"ChangeMe123"}' | jq -r .accessToken)
```

#### Create Employee (Admin Only)
```bash
curl -X POST http://localhost:3000/api/auth/register \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"dev1@example.com","password":"ChangeMe123"}'
```

#### Login as Employee
```bash
EMP_TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"dev1@example.com","password":"ChangeMe123"}' | jq -r .accessToken)
```

#### Test Permissions
```bash
# Employee can GET items
curl -H "Authorization: Bearer $EMP_TOKEN" http://localhost:3000/api/items

# Only admin can POST items
curl -X POST http://localhost:3000/api/items \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Paper","qty":50}'
```

## API Endpoints

### Authentication
- `POST /api/auth/register` - Register new user (admin only after bootstrap)
- `POST /api/auth/login` - Login and get JWT token
- `GET /api/me` - Get current user info

### Items (Inventory)
- `GET /api/items` - List items (any authenticated user)
- `POST /api/items` - Create item (admin only)

## Security Features

- **JWT Tokens**: Short-lived (15 minutes) with proper signing
- **Password Hashing**: bcrypt with salt rounds
- **Rate Limiting**: 30 requests per minute per IP
- **RBAC**: Role-based access control
- **Bootstrap Security**: First user becomes admin automatically

## Environment Variables

Create a `.env` file:
```
JWT_SECRET=change_me
JWT_ISSUER=moleculer-saas
PORT=3000
MYSQL_HOST=localhost
MYSQL_USER=root
MYSQL_PASSWORD=123
MYSQL_DATABASE=moleculer_saas
```

## Project Structure

```
moleculer-jwt-saas/
├─ services/
│  ├─ api.service.js        # API Gateway: JWT verify + RBAC
│  ├─ auth.service.js       # register, login, me
│  ├─ users.service.js      # MariaDB users (Sequelize ORM)
│  └─ items.service.js      # Simple inventory (MariaDB + Sequelize)
├─ package.json
└─ .env                     # JWT_SECRET=...  JWT_ISSUER=...
```

## Next Steps

- Add refresh tokens for longer sessions
- Implement user management UI
- Add more sophisticated RBAC rules
- Add audit logging

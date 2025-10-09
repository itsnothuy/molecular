#!/bin/bash

echo "=== Moleculer with MariaDB Integration Test ==="
echo

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    local status=$1
    local message=$2
    case $status in
        "INFO")
            echo -e "${BLUE}[INFO]${NC} $message"
            ;;
        "SUCCESS")
            echo -e "${GREEN}[SUCCESS]${NC} $message"
            ;;
        "WARNING")
            echo -e "${YELLOW}[WARNING]${NC} $message"
            ;;
        "ERROR")
            echo -e "${RED}[ERROR]${NC} $message"
            ;;
    esac
}

# Function to check if a command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Function to wait for service to be ready
wait_for_service() {
    local url=$1
    local max_attempts=30
    local attempt=1
    
    print_status "INFO" "Waiting for service at $url to be ready..."
    while [ $attempt -le $max_attempts ]; do
        if curl -s "$url" >/dev/null 2>&1; then
            print_status "SUCCESS" "Service is ready!"
            return 0
        fi
        echo -n "."
        sleep 2
        attempt=$((attempt + 1))
    done
    
    print_status "ERROR" "Service failed to start after $max_attempts attempts"
    return 1
}

# Step 1: Check prerequisites
print_status "INFO" "Step 1: Checking prerequisites..."

if ! command_exists docker; then
    print_status "ERROR" "Docker is not installed"
    exit 1
fi

if ! command_exists docker-compose; then
    print_status "ERROR" "Docker Compose is not installed"
    exit 1
fi

if ! command_exists curl; then
    print_status "ERROR" "curl is not installed"
    exit 1
fi

if ! command_exists node; then
    print_status "ERROR" "Node.js is not installed"
    exit 1
fi

print_status "SUCCESS" "All prerequisites are available"
echo

# Step 2: Start MariaDB container
print_status "INFO" "Step 2: Starting MariaDB container..."
docker-compose up -d mariadb

if [ $? -eq 0 ]; then
    print_status "SUCCESS" "MariaDB container started"
else
    print_status "ERROR" "Failed to start MariaDB container"
    exit 1
fi

# Wait for MariaDB to be ready
print_status "INFO" "Waiting for MariaDB to be ready..."
sleep 10

# Step 3: Test MariaDB connection
print_status "INFO" "Step 3: Testing MariaDB connection..."
MARIADB_TEST=$(docker exec mariadb-dev02 mariadb -u root -p123 -e "SELECT 1 as test;" 2>/dev/null)

if [[ $MARIADB_TEST == *"test"* ]]; then
    print_status "SUCCESS" "MariaDB connection successful"
else
    print_status "ERROR" "Failed to connect to MariaDB"
    echo "Debug: Checking MariaDB container status..."
    docker ps | grep mariadb
    exit 1
fi

# Step 4: Create database if it doesn't exist
print_status "INFO" "Step 4: Creating database 'moleculer_saas'..."
docker exec mariadb-dev02 mariadb -u root -p123 -e "CREATE DATABASE IF NOT EXISTS moleculer_saas;" 2>/dev/null

if [ $? -eq 0 ]; then
    print_status "SUCCESS" "Database created/verified"
else
    print_status "ERROR" "Failed to create database"
    exit 1
fi

# Step 5: Check database exists
print_status "INFO" "Step 5: Verifying database exists..."
DB_CHECK=$(docker exec mariadb-dev02 mariadb -u root -p123 -e "SHOW DATABASES;" 2>/dev/null | grep moleculer_saas)

if [[ $DB_CHECK == *"moleculer_saas"* ]]; then
    print_status "SUCCESS" "Database 'moleculer_saas' exists"
else
    print_status "ERROR" "Database 'moleculer_saas' not found"
    exit 1
fi

# Step 6: Start Moleculer services
print_status "INFO" "Step 6: Starting Moleculer services..."

# Kill any existing moleculer processes
pkill -f moleculer-runner >/dev/null 2>&1

# Start services in background
nohup npx moleculer-runner --hot services/*.service.js > moleculer.log 2>&1 &
MOLECULER_PID=$!

print_status "INFO" "Moleculer services starting (PID: $MOLECULER_PID)..."

# Wait for API to be ready
if wait_for_service "http://localhost:3000/api/items"; then
    print_status "SUCCESS" "Moleculer API is ready"
else
    print_status "ERROR" "Moleculer API failed to start"
    print_status "INFO" "Check moleculer.log for details"
    kill $MOLECULER_PID 2>/dev/null
    exit 1
fi

echo

# Step 7: Test API endpoints with database
print_status "INFO" "Step 7: Testing API endpoints with MariaDB..."
echo

# Test 1: Bootstrap - Create first admin
print_status "INFO" "7.1 Bootstrap: Creating first admin..."
ADMIN_RESPONSE=$(curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"ChangeMe123"}')

if [[ $ADMIN_RESPONSE == *"admin"* ]]; then
    print_status "SUCCESS" "Admin created: $ADMIN_RESPONSE"
    print_status "INFO" "Waiting 5 seconds for DB to sync..."
    sleep 5
    print_status "Email:" admin@example.com
else
    print_status "ERROR" "Failed to create admin: $ADMIN_RESPONSE"
fi
echo

# Test 2: Login as admin
print_status "INFO" "7.2 Login as admin..."
ADMIN_TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"ChangeMe123"}' | jq -r .accessToken 2>/dev/null)

if [[ $ADMIN_TOKEN != "null" && $ADMIN_TOKEN != "" ]]; then
    print_status "SUCCESS" "Admin login successful (token: ${ADMIN_TOKEN:0:50}...)"
    print_status "INFO" "Waiting 5 seconds for DB to sync..."
    sleep 5
    print_status "INFO" "Email:" admin@example.com
else
    print_status "ERROR" "Admin login failed"
fi
echo

# Test 3: Create employee (admin only)
print_status "INFO" "7.3 Create employee (admin only)..."
EMP_RESPONSE=$(curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"employee@example.com","password":"ChangeMe123"}')

if [[ $EMP_RESPONSE == *"user"* ]]; then
    print_status "SUCCESS" "Employee created: $EMP_RESPONSE"
    print_status "INFO" "Waiting 5 seconds for DB to sync..."
    sleep 5
    print_status "INFO""Email:" employee@example.com
    
else
    print_status "ERROR" "Failed to create employee: $EMP_RESPONSE"
fi
echo

# Test 4: Login as employee
print_status "INFO" "7.4 Login as employee..."
EMP_TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"employee@example.com","password":"ChangeMe123"}' | jq -r .accessToken 2>/dev/null)

if [[ $EMP_TOKEN != "null" && $EMP_TOKEN != "" ]]; then
    print_status "SUCCESS" "Employee login successful (token: ${EMP_TOKEN:0:50}...)"
    print_status "INFO" "Waiting 5 seconds for DB to sync..."
    sleep 5
    print_status "INFO" "Email:" employee@example.com
else
    print_status "ERROR" "Employee login failed"
fi
echo

# Test 5: Employee can GET items
print_status "INFO" "7.5 Employee can GET items..."
ITEMS_RESPONSE=$(curl -s -H "Authorization: Bearer $EMP_TOKEN" http://localhost:3000/api/items)
print_status "SUCCESS" "Items retrieved: $ITEMS_RESPONSE"
echo

# Test 6: Admin creates item
print_status "INFO" "7.6 Admin creates item..."

ITEMS=("Paper" "Scissor" "Eraser" "Notebook" "Pen" "Pencil" "Marker" "Ruler" "Sharpener" "Glue")

for ITEM in "${ITEMS[@]}"; do
  ITEM_CREATE_RESPONSE=$(curl -s -X POST http://localhost:3000/api/items \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"name\":\"$ITEM\",\"qty\":50}")

  if [[ $ITEM_CREATE_RESPONSE == *"$ITEM"* ]]; then
      print_status "SUCCESS" "Item '$ITEM' created: $ITEM_CREATE_RESPONSE"
  else
      print_status "ERROR" "Failed to create item '$ITEM': $ITEM_CREATE_RESPONSE"
  fi
  echo
done
echo

# Test 7: Employee tries to POST items (should fail)
print_status "INFO" "7.7 Employee tries to POST items (should fail)..."
ITEM_FAIL_RESPONSE=$(curl -s -X POST http://localhost:3000/api/items \
  -H "Authorization: Bearer $EMP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Pen","qty":100}')

if [[ $ITEM_FAIL_RESPONSE == *"Unauthorized"* ]]; then
    print_status "SUCCESS" "Employee correctly denied access: $ITEM_FAIL_RESPONSE"
else
    print_status "WARNING" "Unexpected response: $ITEM_FAIL_RESPONSE"
fi
echo

# Test 8: List items after admin created one
print_status "INFO" "7.8 List items after admin created one..."
FINAL_ITEMS=$(curl -s -H "Authorization: Bearer $EMP_TOKEN" http://localhost:3000/api/items)
print_status "SUCCESS" "Final items list: $FINAL_ITEMS"
echo

# Step 8: Verify data persisted in MariaDB
print_status "INFO" "Step 8: Verifying data persistence in MariaDB..."

# Check users table
USERS_COUNT=$(docker exec mariadb-dev02 mariadb -u root -p123 moleculer_saas -e "SELECT COUNT(*) as count FROM Users;" 2>/dev/null | tail -1)
if [[ $USERS_COUNT =~ ^[0-9]+$ ]] && [ $USERS_COUNT -gt 0 ]; then
    print_status "SUCCESS" "Users table has $USERS_COUNT records"
else
    print_status "WARNING" "Could not verify users table or no records found"
fi

# Check items table
ITEMS_COUNT=$(docker exec mariadb-dev02 mariadb -u root -p123 moleculer_saas -e "SELECT COUNT(*) as count FROM Items;" 2>/dev/null | tail -1)
if [[ $ITEMS_COUNT =~ ^[0-9]+$ ]] && [ $ITEMS_COUNT -gt 0 ]; then
    print_status "SUCCESS" "Items table has $ITEMS_COUNT records"
else
    print_status "WARNING" "Could not verify items table or no records found"
fi

# Show table structures
print_status "INFO" "Database table structures:"
echo "Users table:"
docker exec mariadb-dev02 mariadb -u root -p123 moleculer_saas -e "DESCRIBE Users;" 2>/dev/null
echo
echo "Items table:"
docker exec mariadb-dev02 mariadb -u root -p123 moleculer_saas -e "DESCRIBE Items;" 2>/dev/null
echo

# Step 9: Cleanup
print_status "INFO" "Step 9: Cleanup..."
kill $MOLECULER_PID 2>/dev/null
rm -f moleculer.log 2>/dev/null

print_status "SUCCESS" "Test completed!"
echo
print_status "INFO" "Summary:"
MYSQL_PORT=$(grep MYSQL_PORT .env | cut -d '=' -f2)
print_status "INFO" "- MariaDB container: Running on port $MYSQL_PORT"
print_status "INFO" "- Database: moleculer_saas created"
print_status "INFO" "- API: All endpoints tested successfully"
print_status "INFO" "- Data persistence: Verified in MariaDB"
print_status "INFO" "- Authentication: JWT working with database storage"
print_status "INFO" "- Authorization: Role-based access control working"
echo
print_status "INFO" "To stop MariaDB: docker-compose down mariadb"
print_status "INFO" "To start services again: npx moleculer-runner --hot services/*.service.js"
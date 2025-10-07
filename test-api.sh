#!/bin/bash

echo "=== Moleculer JWT SaaS Test ==="
echo

# Test 1: Bootstrap - Create first admin (no token needed)
echo "1. Bootstrap: Creating first admin..."
ADMIN_RESPONSE=$(curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"ChangeMe123"}')
echo "Response: $ADMIN_RESPONSE"
echo

# Test 2: Login as admin
echo "2. Login as admin..."
ADMIN_TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"ChangeMe123"}' | jq -r .accessToken)
echo "Admin token: ${ADMIN_TOKEN:0:50}..."
echo

# Test 3: Create employee (admin only)
echo "3. Create employee (admin only)..."
EMP_RESPONSE=$(curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"employee@example.com","password":"ChangeMe123"}')
echo "Response: $EMP_RESPONSE"
echo

# Test 4: Login as employee
echo "4. Login as employee..."
EMP_TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"employee@example.com","password":"ChangeMe123"}' | jq -r .accessToken)
echo "Employee token: ${EMP_TOKEN:0:50}..."
echo

# Test 5: Employee can GET items
echo "5. Employee can GET items..."
curl -s -H "Authorization: Bearer $EMP_TOKEN" http://localhost:3000/api/items
echo
echo

# Test 6: Only admin can POST items
echo "6. Admin creates item..."
curl -s -X POST http://localhost:3000/api/items \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Paper","qty":50}'
echo
echo

# Test 7: Employee tries to POST items (should fail)
echo "7. Employee tries to POST items (should fail)..."
curl -s -X POST http://localhost:3000/api/items \
  -H "Authorization: Bearer $EMP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Pen","qty":100}'
echo
echo

# Test 8: List items again
echo "8. List items after admin created one..."
curl -s -H "Authorization: Bearer $EMP_TOKEN" http://localhost:3000/api/items
echo
echo

echo "=== Test Complete ==="

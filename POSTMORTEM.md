# Postmortem: Database Connection and Service Configuration Issues

## **Incident Summary**
### **Date**: October 9, 2025
### **Duration**: ~2 hours
### **Impact**: 
- Moleculer services (`users` and `items`) were unable to connect to the MariaDB database.
- API endpoints were non-functional due to database connection errors.
- Authentication and authorization workflows were broken.

---

## **Root Cause**
1. **Database Connection Errors**:
   - The `users` and `items` services were configured to connect to `localhost:3306`, but MariaDB was running on port `3307`.
   - The `root` user lacked proper privileges for `localhost` and `127.0.0.1`.

2. **Database State Issues**:
   - Old MariaDB containers and volumes caused conflicts, leading to inconsistent database states.

3. **Service Configuration**:
   - The services were hardcoded to use `localhost:3306` instead of dynamically reading the port from environment variables.

---

## **Resolution**
### **Step 1: Reset the Database**
- Stopped and removed the existing MariaDB container.
- Deleted the old MariaDB data volume to ensure a clean slate.

### **Step 2: Update Environment Configuration**
- Added `MYSQL_PORT=3307` to the `.env` file to match the port exposed by the MariaDB container.
- Verified all other database credentials (`MYSQL_USER`, `MYSQL_PASSWORD`, etc.) in the `.env` file.

### **Step 3: Update Service Configuration**
- Updated `users.service.js` and `items.service.js` to use the `MYSQL_PORT` environment variable.
- Ensured the services dynamically read the database configuration from `.env`.

### **Step 4: Start Fresh MariaDB Container**
- Started a new MariaDB container with the updated configuration.
- Verified the database connection inside the container and from the host.

### **Step 5: Test Moleculer Services**
- Restarted the Moleculer services.
- Verified that the `users` and `items` services connected to the database successfully.

### **Step 6: Run the Test Script**
- Executed the `test-mariadb.sh` script to verify the full functionality of the system.
- Tested API endpoints, authentication, authorization, and CRUD operations.

---

## **Outcome**
### **Database Setup**:
- MariaDB container running successfully on port `3307`.
- Database connection verified.
- Data persistence confirmed with 2 users and 10 items in the database.

### **API Functionality**:
- Admin and employee users created successfully.
- JWT authentication and role-based authorization working as expected.
- CRUD operations verified.

### **System Status**:
- Fully operational with all services connected to the database.
- API endpoints responding correctly.

---

## **Action Items**
### **Immediate**:
1. Ensure all services use environment variables for database configuration.
2. Document the database setup process in the `README.md`.

### **Long-Term**:
1. Implement automated tests to verify database connectivity during deployment.
2. Use Docker Compose health checks to ensure services wait for the database to be ready.
3. Regularly clean up unused containers and volumes to avoid conflicts.

---

**Prepared by**: [Your Name]
#!/bin/bash

# Test Script: Moleculer with MariaDB Integration (with Reset)
# This script ensures a clean database state before running the tests.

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

# Step 0: Reset the Database
print_status "INFO" "Step 0: Resetting the database..."

# Stop and remove the MariaDB container
print_status "INFO" "Stopping and removing the MariaDB container..."
docker stop mariadb-dev02 >/dev/null 2>&1
if docker rm mariadb-dev02 >/dev/null 2>&1; then
    print_status "SUCCESS" "MariaDB container removed."
else
    print_status "WARNING" "MariaDB container was not running."
fi

# Remove the MariaDB data volume
print_status "INFO" "Removing the MariaDB data volume..."
if docker volume rm moleculer-jwt-saascopy_mariadb_data >/dev/null 2>&1; then
    print_status "SUCCESS" "MariaDB data volume removed."
else
    print_status "WARNING" "MariaDB data volume not found."
fi

# Start fresh MariaDB container
print_status "INFO" "Starting a fresh MariaDB container..."
docker-compose up -d mariadb
if [ $? -eq 0 ]; then
    print_status "SUCCESS" "MariaDB container started."
else
    print_status "ERROR" "Failed to start MariaDB container."
    exit 1
fi

# Wait for MariaDB to be ready
print_status "INFO" "Waiting for MariaDB to be ready..."
sleep 10

# Proceed with the original test script
print_status "INFO" "Proceeding with the original test script..."
./test-mariadb.sh
#!/bin/bash
# Build script for portal frontend

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
PORTAL_FRONTEND_DIR="$PROJECT_ROOT/portal-frontend"
BACKEND_DIR="$PROJECT_ROOT/backend-src"

echo "Building portal frontend..."
cd "$PORTAL_FRONTEND_DIR"
npm ci
npm run build

echo "Copying portal.html to backend..."
cp "$PORTAL_FRONTEND_DIR/dist/index.html" "$BACKEND_DIR/internal/api/portal.html"

echo "Portal frontend build complete!"

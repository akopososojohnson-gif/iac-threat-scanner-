#!/bin/bash

# IaC Threat Scanner - Startup Script
# Usage: ./start.sh [backend|frontend|all]

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Get script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"
FRONTEND_DIR="$SCRIPT_DIR/frontend"

# Function to check if a port is in use
check_port() {
    local port=$1
    if lsof -Pi :"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
        return 0
    else
        return 1
    fi
}

# Function to kill process on a port
kill_port() {
    local port=$1
    if check_port "$port"; then
        echo -e "${YELLOW}Port $port is in use, stopping existing process...${NC}"
        lsof -ti :"$port" | xargs kill -9 2>/dev/null || true
        sleep 1
    fi
}

# Start backend
start_backend() {
    echo -e "${GREEN}Starting Backend...${NC}"
    
    # Kill existing process on port 8000
    kill_port 8000
    
    cd "$BACKEND_DIR"
    
    # Check if virtual environment exists
    if [ ! -d "venv" ]; then
        echo -e "${RED}Virtual environment not found. Please run setup first.${NC}"
        exit 1
    fi
    
    # Activate virtual environment and start backend
    source venv/bin/activate
    nohup uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload > /tmp/iac-backend.log 2>&1 &
    
    # Wait for backend to start
    echo "Waiting for backend to start..."
    for i in {1..30}; do
        if curl -s http://localhost:8000/api/health >/dev/null 2>&1; then
            echo -e "${GREEN}✓ Backend running at http://localhost:8000${NC}"
            return 0
        fi
        sleep 1
    done
    
    echo -e "${RED}✗ Backend failed to start${NC}"
    echo "Check logs: /tmp/iac-backend.log"
    return 1
}

# Start frontend
start_frontend() {
    echo -e "${GREEN}Starting Frontend...${NC}"
    
    # Kill existing process on port 5173
    kill_port 5173
    
    cd "$FRONTEND_DIR"
    
    # Check if node_modules exists
    if [ ! -d "node_modules" ]; then
        echo -e "${YELLOW}node_modules not found, running npm install...${NC}"
        npm install
    fi
    
    # Clean vite cache if it has permission issues
    if [ -d "node_modules/.vite" ]; then
        rm -rf node_modules/.vite 2>/dev/null || {
            echo -e "${YELLOW}Fixing vite cache permissions...${NC}"
            mv node_modules/.vite node_modules/.vite.old.$$ 2>/dev/null || true
        }
    fi
    
    # Start frontend
    nohup npm run dev > /tmp/iac-frontend.log 2>&1 &
    
    # Wait for frontend to start
    echo "Waiting for frontend to start..."
    for i in {1..30}; do
        if curl -s -o /dev/null -w "%{http_code}" http://localhost:5173/ 2>/dev/null | grep -q "200"; then
            echo -e "${GREEN}✓ Frontend running at http://localhost:5173${NC}"
            return 0
        fi
        sleep 1
    done
    
    echo -e "${RED}✗ Frontend failed to start${NC}"
    echo "Check logs: /tmp/iac-frontend.log"
    return 1
}

# Stop all services
stop_all() {
    echo -e "${YELLOW}Stopping all services...${NC}"
    kill_port 8000
    kill_port 5173
    echo -e "${GREEN}✓ All services stopped${NC}"
}

# Show status
status() {
    echo -e "${GREEN}Service Status:${NC}"
    
    if check_port 8000; then
        echo -e "  Backend:  ${GREEN}Running${NC} (http://localhost:8000)"
    else
        echo -e "  Backend:  ${RED}Stopped${NC}"
    fi
    
    if check_port 5173; then
        echo -e "  Frontend: ${GREEN}Running${NC} (http://localhost:5173)"
    else
        echo -e "  Frontend: ${RED}Stopped${NC}"
    fi
}

# Show logs
logs() {
    echo -e "${GREEN}Showing logs (Ctrl+C to exit)...${NC}"
    tail -f /tmp/iac-backend.log /tmp/iac-frontend.log 2>/dev/null || true
}

# Main command handler
case "${1:-all}" in
    backend)
        start_backend
        ;;
    frontend)
        start_frontend
        ;;
    all)
        start_backend
        start_frontend
        echo ""
        echo -e "${GREEN}=================================${NC}"
        echo -e "${GREEN}IaC Threat Scanner is running!${NC}"
        echo -e "${GREEN}=================================${NC}"
        echo ""
        echo "Backend:  http://localhost:8000"
        echo "Frontend: http://localhost:5173"
        echo "API Docs: http://localhost:8000/docs"
        echo ""
        echo "Commands:"
        echo "  ./start.sh stop    - Stop all services"
        echo "  ./start.sh status  - Check service status"
        echo "  ./start.sh logs    - View logs"
        ;;
    stop)
        stop_all
        ;;
    status)
        status
        ;;
    logs)
        logs
        ;;
    *)
        echo "Usage: $0 [backend|frontend|all|stop|status|logs]"
        echo ""
        echo "Commands:"
        echo "  backend  - Start only the backend"
        echo "  frontend - Start only the frontend"
        echo "  all      - Start both backend and frontend (default)"
        echo "  stop     - Stop all services"
        echo "  status   - Check service status"
        echo "  logs     - View logs"
        exit 1
        ;;
esac

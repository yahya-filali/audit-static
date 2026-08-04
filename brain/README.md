# Smart Audit Tool v2.0

> Comprehensive IT infrastructure audit and security scanning platform

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- Node.js 16+
- npm or yarn

### Installation

#### 1. Backend Setup
```bash
cd backend

# Install Python dependencies
pip install -r requirements.txt

# Create database tables
python -c "from database import create_db_and_tables; create_db_and_tables()"

# Start backend server
python -m uvicorn main:app --reload
```

Backend will be available at: http://localhost:8000

#### 2. Frontend Setup
```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm run dev
```

Frontend will be available at: http://localhost:5173

#### 3. (Optional) Deploy Agent
```bash
cd agent

# Run agent on target machine
python collector.py
```

### Using start_app.bat (Windows)
```bash
# From project root
start_app.bat
```

This will automatically start both backend and frontend.

---

## 🎯 Features

### Core Functionality
- ✅ **Network Scanning**: Parallel host discovery and port scanning
- ✅ **Security Analysis**: Detect dangerous ports and vulnerabilities
- ✅ **Infrastructure Audit**: OS EOL detection, redundancy checks, network segmentation
- ✅ **Agent Monitoring**: Track deployed agents with heartbeat
- ✅ **Risk Assessment**: Automated risk scoring system

### API Features
- ✅ **Authentication**: JWT-based auth with role-based access
- ✅ **Scan Management**: Create, track, and cancel scans
- ✅ **Report Generation**: Security and infrastructure reports
- ✅ **CSV Export**: Download scan results and security findings

### Web Interface
- ✅ **Dashboard**: Real-time statistics and scan overview
- ✅ **Scan Results**: View all scans with detailed host information
- ✅ **Security Dashboard**: Filter and review security findings

---

## 📊 API Documentation

### Scan Endpoints
```bash
# Start a network scan
POST /api/v1/scan/network
{
  "network_prefix": "192.168.1",
  "ports": [22, 80, 443, 3389]
}

# Get scan status
GET /api/v1/scan/{scan_id}

# Get scan results
GET /api/v1/scan/{scan_id}/results

# List all scans
GET /api/v1/scans?skip=0&limit=20

# Cancel scan
DELETE /api/v1/scan/{scan_id}
```

### Agent Endpoints
```bash
# List all agents
GET /api/v1/agents

# Get agent details
GET /api/v1/agents/{agent_id}
```

### Report Endpoints
```bash
# Security report
GET /api/v1/reports/security

# Infrastructure report
GET /api/v1/reports/infrastructure

# Combined report
GET /api/v1/reports/combined

# Export CSV
GET /api/v1/reports/security/export?format=csv
```

### Authentication Endpoints
```bash
# Register user
POST /api/v1/auth/register
{
  "username": "admin",
  "email": "admin@example.com",
  "password": "secure_password",
  "role": "admin"
}

# Login
POST /api/v1/auth/login
{
  "username": "admin",
  "password": "secure_password"
}

# Get current user
GET /api/v1/auth/me
```

---

## 🔧 Configuration

### Backend
- **Database**: SQLite (`audit_database.db`)
- **CORS**: Update allowed origins in `backend/main.py`
- **JWT Secret**: Configure `JWT_SECRET_KEY` using environment variables instead of hardcoding it.

⚠️ **Security Warning**: Only run network scans against authorized systems. Obtain written permission before scanning and comply with all legal and policy requirements.

### Frontend
- **API URL**: Update `API_BASE` in components if backend runs on different URL

---

## 📁 Project Structure

```
smart-audit-tool/
├── backend/              # FastAPI backend
│   ├── api/             # API endpoints
│   ├── core/            # Core logic (scanner, analyzer)
│   ├── models/          # Database models
│   ├── auth_utils.py    # Authentication utilities
│   ├── database.py      # Database configuration
│   └── main.py          # FastAPI app
├── frontend/            # React frontend
│   └── src/
│       ├── components/  # React components
│       └── App.jsx      # Main app
├── agent/               # Deployable agent
│   └── collector.py     # System info collector
└── start_app.bat        # Windows startup script
```

---

## 🧪 Testing

### Run Backend Tests (TODO)
```bash
cd backend
pytest -v --cov=.
```

### Run Frontend Tests (TODO)
```bash
cd frontend
npm test
```

---

## 🚀 What's New in v2.0

### Database & Infrastructure
- 🆕 6 database models (was 2)
- 🆕 Persistent scan job tracking
- 🆕 Agent registration and monitoring
- 🆕 User authentication system

### Performance
- ⚡ 50x faster port scanning (parallel execution)
- ⚡ Real-time progress tracking
- ⚡ Database connection pooling

### Security Analysis
- 🔍 8 dangerous port types detected (was 4)
- 🔍 Risk scoring system
- 🔍 Infrastructure recommendations
- 🔍 OS EOL detection

### New Features
- 🎯 JWT authentication
- 🎯 CSV export
- 🎯 Scan history with pagination
- 🎯 Agent heartbeat monitoring
- 🎯 CORS restrictions

### Frontend
- 🎨 Scan Results component
- 🎨 Security Dashboard
- 🎨 Real-time status updates

---

## ⚙️ Advanced Usage

### Custom Port Scanning
```python
from core.scanner import NetworkScanner

def my_progress_callback(percentage, message):
    print(f"{percentage}%: {message}")

scanner = NetworkScanner(progress_callback=my_progress_callback)
results = scanner.scan_network("192.168.1", ports=[80, 443, 8080, 8443])
```

### Programmatic Security Analysis
```python
from core.analyzer import Analyzer
from database import get_db_session

with get_db_session() as session:
    analyzer = Analyzer(session)
    
    # Get security issues
    issues = analyzer.analyze_security()
    
    # Calculate risk
    risk = analyzer.get_risk_score(issues)
    
    print(f"Risk Level: {risk['risk_level']}")
    print(f"Critical Issues: {risk['critical_issues']}")
```

---

## 📝 Known Limitations

- ⏳ WebSocket support not yet implemented (polling used instead)
- ⏳ PDF export not implemented
- ⏳ SSL certificate validation disabled for vSphere
- ⏳ Integration credentials stored unencrypted
- ⏳ No unit/integration tests yet

---

## 🗺️ Roadmap

### Phase 5: Testing (Next)
- Unit tests for scanner and analyzer
- API integration tests
- Frontend component tests

### Phase 6: Documentation
- API documentation (OpenAPI/Swagger)
- Deployment guide
- User manual

### Future Enhancements
- WebSocket real-time updates
- PDF report generation
- Scheduled scans
- Email notifications
- Cloud integration (AWS, Azure)
- Advanced network mapping
- Compliance frameworks (CIS, NIST)

---

## 🤝 Contributing

This is an internal IT audit tool. For feature requests or bug reports, please contact the development team.

---

## 📄 License

Internal use only - [Your Organization]

---

## 🆘 Support

For issues or questions:
1. Check the [walkthrough.md](./walkthrough.md) for detailed documentation
2. Review the [implementation_plan.md](./implementation_plan.md)
3. Contact the development team

---

**Version**: 2.0.0  
**Last Updated**: January 2026

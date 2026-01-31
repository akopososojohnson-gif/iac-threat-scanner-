# IaC Threat Modeling Scanner

An intelligent security scanner for Infrastructure-as-Code (IaC) files. Analyzes Docker Compose and Kubernetes configurations to detect vulnerabilities, hardcoded secrets, and security misconfigurations.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.11+-blue.svg)
![React](https://img.shields.io/badge/react-18+-61DAFB.svg)

## Features

- 🔍 **Static Analysis** - Parse and analyze Docker Compose & Kubernetes YAML
- 🛡️ **15+ Security Rules** - Detect privilege escalation, credential exposure, and more
- 🔐 **Secret Detection** - Find hardcoded passwords, API keys, and tokens
- 📊 **Risk Scoring** - CVSS-inspired scoring for threat prioritization
- 🌐 **Interactive Graph** - Visualize architecture and data flows
- 📱 **Modern UI** - React + Tailwind with smooth animations

## Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+
- npm or yarn

### Installation

```bash
# Clone the repository
git clone <repo-url>
cd iac-threat-scanner

# Setup Backend
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt

# Setup Frontend
cd ../frontend
npm install
```

### Running the Application

**Option 1: Using the start script**

```bash
# From project root
chmod +x start.sh
./start.sh
```

**Option 2: Manual start**

```bash
# Terminal 1 - Backend
cd backend
source venv/bin/activate
uvicorn app.main:app --reload --port 8000

# Terminal 2 - Frontend
cd frontend
npm run dev
```

The application will be available at:
- Frontend: http://localhost:5173
- Backend API: http://localhost:8000
- API Docs: http://localhost:8000/docs

## Security Rules

| Category | Rules | Description |
|----------|-------|-------------|
| Privilege Escalation | 3 | Root user, privileged mode, dangerous capabilities |
| Information Disclosure | 4 | Exposed databases, sensitive files, debug mode |
| Credential Exposure | 3 | Hardcoded passwords, API keys, connection strings |
| Denial of Service | 2 | Missing resource limits, exposed management |
| Supply Chain | 3 | Latest tags, deprecated images, untrusted registries |

## Architecture

```
┌─────────────────┐      HTTP/REST       ┌─────────────────┐
│   React Frontend │ ◄──────────────────► │   FastAPI       │
│   (Vite +        │   (analysis API)     │   Backend       │
│    Tailwind)     │                      │                 │
└─────────────────┘                      │  - Parser       │
                                         │  - Rule Engine  │
                                         │  - Risk Scorer  │
                                         └─────────────────┘
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/analyze` | POST | Analyze YAML content |
| `/api/analyze/upload` | POST | Upload and analyze file |
| `/api/health` | GET | Health check |

## Project Structure

```
iac-threat-scanner/
├── backend/                 # FastAPI Backend
│   ├── app/
│   │   ├── main.py         # FastAPI entry
│   │   ├── parser.py       # YAML parsing (Algorithm 1)
│   │   ├── graph_builder.py # NetworkX graph
│   │   ├── rule_engine.py  # PyDatalog rules (Algorithm 2)
│   │   ├── risk_scorer.py  # Scoring algo (Algorithm 3)
│   │   └── secret_detector.py # Pattern matching (Algorithm 4)
│   └── requirements.txt
│
├── frontend/               # React Frontend
│   ├── src/
│   │   ├── components/     # Reusable components
│   │   ├── pages/          # Page components
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── package.json
│   └── tailwind.config.js
│
└── datasets/               # Test data
    ├── vulnerable/         # Vulhub configs
    ├── secure/             # Awesome Compose
    └── testcases/          # Labeled test cases
```

## Development

### Running Tests

```bash
# Backend tests
cd backend
pytest tests/

# Frontend tests
cd frontend
npm test
```

### Adding New Rules

Edit `backend/app/rule_engine.py`:

```python
def _check_custom_rule(self, graph):
    """RULE-XXX: Your custom rule"""
    for node, attrs in graph.graph.nodes(data=True):
        # Your logic here
        if condition:
            self._add_finding(
                rule_id='RULE-XXX',
                category='your_category',
                title='Your Rule Title',
                description='Description of the issue',
                service_name=node,
                severity='HIGH',
                evidence={'key': 'value'},
                remediation='How to fix',
                cwe_id='CWE-XXX'
            )
```

## Datasets

The scanner can be tested with:

- **Vulhub** - 100+ vulnerable Docker configurations
- **Awesome Compose** - 30+ production-ready examples
- **WebGoat/DVWA/Juice Shop** - Educational vulnerable apps

Download datasets:

```bash
cd datasets/vulnerable
git clone https://github.com/vulhub/vulhub.git

cd ../secure
git clone https://github.com/docker/awesome-compose.git
```

## License

MIT License - See LICENSE file for details

## Citation

```bibtex
@software{iac_threat_scanner,
  title={IaC Threat Modeling Scanner},
  author={Your Name},
  year={2024},
  note={Static analysis tool for Infrastructure-as-Code security}
}
```

"""
FastAPI Backend for IaC Threat Modeling Scanner
"""
from fastapi import FastAPI, File, UploadFile, HTTPException, Depends, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import yaml
import tempfile
import os
import json
import hashlib
import sys

# Add ai-model directory to path for algorithm5
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), '..', 'ai-model'))

from .parser import IaCParser
from .graph_builder import GraphBuilder
from .rule_engine import RuleEngine, RuleFinding
from .risk_scorer import RiskScorer
from .secret_detector import SecretDetector
from .logical_reasoner import LogicalReasoner
from .iac_processor import IaCProcessor
from .terraform_parser import TerraformParser
from .ansible_parser import AnsibleParser
from .database import init_db, create_default_user, get_db, User, ScanResult
from .auth import router as auth_router, get_current_user
from sqlalchemy.orm import Session

# Import Algorithm 5: Security NLP
try:
    from algorithm5_security_nlp import SecurityNLP, ReportGenerator
    NLP_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Algorithm 5 (Security NLP) not available: {e}")
    NLP_AVAILABLE = False

app = FastAPI(
    title="IaC Threat Scanner API",
    description="Static analysis for Docker Compose & Kubernetes security",
    version="1.0.0"
)

# CORS for React frontend
# Allow all origins in development, restrict in production
allow_origins = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
if os.getenv("ALLOW_ALL_ORIGINS", "false").lower() == "true":
    allow_origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include auth router
app.include_router(auth_router)

# Request/Response Models
class AnalysisRequest(BaseModel):
    content: str
    filename: str

class ThreatFinding(BaseModel):
    id: str
    severity: str
    category: str
    title: str
    description: str
    location: Dict[str, Any]
    evidence: Dict[str, Any]
    remediation: str
    cwe_id: Optional[str] = None
    cvss_score: float

class AnalysisResponse(BaseModel):
    filename: str
    summary: Dict[str, int]
    overall_risk_score: float
    threats: List[ThreatFinding]
    architecture: Dict[str, Any]
    secrets_found: List[Dict[str, Any]]
    scan_id: Optional[int] = None


@app.on_event("startup")
async def startup_event():
    """Initialize database on startup"""
    init_db()
    create_default_user()


@app.get("/")
async def root():
    return {
        "message": "IaC Threat Scanner API",
        "version": "1.0.0",
        "docs": "/docs",
        "auth": "/auth"
    }


@app.post("/api/analyze", response_model=AnalysisResponse)
async def analyze_file(
    request: AnalysisRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Analyze IaC file content for security threats
    Supports: Docker Compose, Kubernetes, Terraform, Ansible
    Requires authentication
    """
    try:
        # Detect file type
        processor = IaCProcessor()
        file_type = processor.detect_file_type(request.content, request.filename)
        
        # Handle Terraform and Ansible files
        if file_type in ['terraform', 'ansible']:
            return await analyze_terraform_or_ansible_api(
                file_type, request.content, request.filename, current_user, db
            )
        
        # Handle Docker Compose and Kubernetes (standard flow)
        return await analyze_docker_or_kubernetes(request, current_user, db)
        
    except yaml.YAMLError as e:
        raise HTTPException(status_code=400, detail=f"Invalid YAML: {str(e)}")
    except Exception as e:
        import traceback
        print(f"Analysis error: {e}")
        print(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")


async def analyze_docker_or_kubernetes(
    request: AnalysisRequest,
    current_user: User,
    db: Session
) -> AnalysisResponse:
    """Analyze Docker Compose or Kubernetes files"""
    # Step 1: Parse YAML
    parser = IaCParser()
    parsed = parser.parse(request.content)
    
    # Step 2: Build Graph
    graph_builder = GraphBuilder()
    graph = graph_builder.build(parsed)
    
    # Step 3: Detect Secrets
    secret_detector = SecretDetector()
    secrets = secret_detector.scan(request.content)
    
    # Step 4: Apply Rules
    rule_engine = RuleEngine()
    raw_threats = rule_engine.analyze(graph, parsed)
    
    # Step 5: Logical Reasoning
    logical_reasoner = LogicalReasoner()
    
    # Convert graph data to facts for logical reasoning
    for node, attrs in graph.graph.nodes(data=True):
        if attrs.get('node_type') == 'service':
            service_name = node
            
            # Add facts about the service
            if attrs.get('privileged'):
                logical_reasoner.add_fact(service_name, "is_privileged", True)
            
            user = attrs.get('user', 'root')
            if user in ['root', '0', None, '']:
                logical_reasoner.add_fact(service_name, "runs_as_root", True)
            
            if attrs.get('exposed'):
                logical_reasoner.add_fact(service_name, "exposed_to_host", True)
                ports = attrs.get('ports', [])
                for port in ports:
                    if ':80' in port or ':443' in port:
                        logical_reasoner.add_fact(service_name, "exposed_to_internet", True)
            
            image = attrs.get('image', '')
            if ':latest' in image or ':' not in image:
                logical_reasoner.add_fact(service_name, "uses_latest_tag", True)
            
            # Check for sensitive mounts
            for volume in parsed.services.get(service_name, {}).volumes:
                if any(s in volume for s in ['docker.sock', '/etc/shadow', '/root']):
                    logical_reasoner.add_fact(service_name, "mounts_sensitive_path", True)
                if 'docker.sock' in volume:
                    logical_reasoner.add_fact(service_name, "mounts_docker_socket", True)
            
            # Check for resource limits
            raw = parsed.services.get(service_name, {}).raw_config
            deploy = raw.get('deploy', {})
            resources = deploy.get('resources', {})
            if not resources or not resources.get('limits'):
                logical_reasoner.add_fact(service_name, "has_no_resource_limits", True)
    
    # Run logical inference
    inferred_threats = logical_reasoner.infer_threats()
    
    # Convert inferred threats to same format as rule engine
    for threat in inferred_threats:
        raw_threats.append(RuleFinding(
            rule_id=f"LOGIC-{threat['rule_name'].upper()}",
            category=threat['threat_type'],
            title=threat['description'],
            description=f"{threat['rule_description']}. Inferred with {threat['confidence']*100:.0f}% confidence.",
            service_name=threat['premises_satisfied'][0]['subject'] if threat['premises_satisfied'] else 'unknown',
            severity=threat['severity'],
            evidence={'inferred': True, 'premises': threat['premises_satisfied']},
            remediation=f"Review the service configuration. Rule: {threat['rule_name']}",
            cwe_id=threat['cwe_id']
        ))
    
    # Step 6: Score Risks
    risk_scorer = RiskScorer()
    threats_list = risk_scorer.score_and_enrich(raw_threats, graph, secrets)
    
    # Convert threats to Pydantic models
    threats = [ThreatFinding(**threat) for threat in threats_list]
    
    # Calculate summary
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for threat in threats:
        summary[threat.severity] = summary.get(threat.severity, 0) + 1
    
    # Calculate overall risk
    scores = sorted([t.cvss_score for t in threats], reverse=True)[:5]
    overall_risk = min(sum(scores) / len(scores), 10.0) if scores else 0.0
    
    # Prepare response
    response_data = {
        "filename": request.filename,
        "summary": summary,
        "overall_risk_score": round(overall_risk, 1),
        "threats": [t.dict() for t in threats],
        "architecture": graph.to_dict(),
        "secrets_found": secrets
    }
    
    # Save scan result to database
    scan_result = ScanResult(
        user_id=current_user.id,
        filename=request.filename,
        file_hash=hashlib.md5(request.content.encode()).hexdigest(),
        overall_risk_score=int(overall_risk),
        findings_count=len(threats),
        secrets_count=len(secrets),
        result_json=json.dumps(response_data)
    )
    db.add(scan_result)
    db.commit()
    db.refresh(scan_result)
    
    # Add scan_id to response for frontend storage
    response_data["scan_id"] = scan_result.id
    
    return AnalysisResponse(**response_data)


async def analyze_terraform_or_ansible_api(
    file_type: str,
    content: str,
    filename: str,
    current_user: User,
    db: Session
) -> AnalysisResponse:
    """Analyze Terraform or Ansible files via API endpoint"""
    processor = IaCProcessor()
    result = processor.process(content, filename)
    
    if 'error' in result:
        raise HTTPException(status_code=400, detail=result['error'])
    
    # Get existing findings from parser
    findings = result['findings']
    
    # Convert to standard threat format
    threats_list = []
    for finding in findings:
        threats_list.append({
            'id': finding['rule_id'],
            'severity': finding['severity'],
            'category': finding['category'],
            'title': finding['title'],
            'description': finding['description'],
            'location': {
                'service': finding.get('resource', 'unknown'),
                'file': filename,
            },
            'evidence': {'provider': finding.get('provider', 'unknown')},
            'remediation': finding['remediation'],
            'cwe_id': finding['cwe_id'],
            'cvss_score': 7.0 if finding['severity'] == 'HIGH' else 
                         9.0 if finding['severity'] == 'CRITICAL' else
                         5.0 if finding['severity'] == 'MEDIUM' else 3.0
        })
    
    # Calculate summary
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for threat in threats_list:
        summary[threat['severity']] = summary.get(threat['severity'], 0) + 1
    
    overall_risk = max([t['cvss_score'] for t in threats_list]) if threats_list else 0.0
    
    # Build architecture info based on file type
    if file_type == 'terraform':
        parsed_data = result['parsed_data']
        architecture = {
            "file_type": file_type,
            "resources_count": len(parsed_data.resources) if parsed_data else 0,
            "modules_count": len(parsed_data.modules) if parsed_data else 0,
            "providers": list(set(r.provider for r in parsed_data.resources)) if parsed_data else [],
            "nodes": [],
            "edges": []
        }
    else:  # ansible
        parsed_data = result['parsed_data']
        architecture = {
            "file_type": file_type,
            "plays_count": len(parsed_data.plays) if parsed_data else 0,
            "nodes": [],
            "edges": []
        }
    
    response_data = {
        "filename": filename,
        "summary": summary,
        "overall_risk_score": round(overall_risk, 1),
        "threats": threats_list,
        "architecture": architecture,
        "secrets_found": [],
        "file_type": file_type
    }
    
    # Save to database
    scan_result = ScanResult(
        user_id=current_user.id,
        filename=filename,
        file_hash=hashlib.md5(content.encode()).hexdigest(),
        overall_risk_score=int(overall_risk),
        findings_count=len(threats_list),
        secrets_count=0,
        result_json=json.dumps(response_data)
    )
    db.add(scan_result)
    db.commit()
    db.refresh(scan_result)
    
    response_data["scan_id"] = scan_result.id
    
    return AnalysisResponse(**response_data)


@app.post("/api/analyze/upload")
async def analyze_upload(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Analyze uploaded IaC file
    Supports: Docker Compose, Kubernetes, Terraform, Ansible
    Requires authentication
    """
    allowed_extensions = ('.yml', '.yaml', '.tf', '.tf.json')
    if not any(file.filename.endswith(ext) for ext in allowed_extensions):
        raise HTTPException(
            status_code=400, 
            detail=f"Only {', '.join(allowed_extensions)} files accepted"
        )
    
    content = await file.read()
    content_str = content.decode('utf-8')
    
    # Detect file type
    processor = IaCProcessor()
    file_type = processor.detect_file_type(content_str, file.filename)
    
    # For Terraform and Ansible, use specialized processing
    if file_type in ['terraform', 'ansible']:
        return await analyze_terraform_or_ansible(file_type, content_str, file.filename, current_user, db)
    
    # For Docker Compose and Kubernetes, use standard processing
    request = AnalysisRequest(content=content_str, filename=file.filename)
    return await analyze_file(request, current_user, db)


async def analyze_terraform_or_ansible(
    file_type: str,
    content: str,
    filename: str,
    current_user: User,
    db: Session
):
    """Specialized analysis for Terraform and Ansible files"""
    try:
        processor = IaCProcessor()
        result = processor.process(content, filename)
        
        if 'error' in result:
            raise HTTPException(status_code=400, detail=result['error'])
        
        # Get existing findings from parser
        findings = result['findings']
        
        # Convert to standard threat format
        threats_list = []
        for finding in findings:
            threats_list.append({
                'id': finding['rule_id'],
                'severity': finding['severity'],
                'category': finding['category'],
                'title': finding['title'],
                'description': finding['description'],
                'location': {
                    'service': finding.get('resource', 'unknown'),
                    'file': filename,
                },
                'evidence': {'provider': finding.get('provider', 'unknown')},
                'remediation': finding['remediation'],
                'cwe_id': finding['cwe_id'],
                'cvss_score': 7.0 if finding['severity'] == 'HIGH' else 
                             9.0 if finding['severity'] == 'CRITICAL' else
                             5.0 if finding['severity'] == 'MEDIUM' else 3.0
            })
        
        # Calculate summary
        summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for threat in threats_list:
            summary[threat['severity']] = summary.get(threat['severity'], 0) + 1
        
        overall_risk = max([t['cvss_score'] for t in threats_list]) if threats_list else 0.0
        
        response_data = {
            "filename": filename,
            "summary": summary,
            "overall_risk_score": round(overall_risk, 1),
            "threats": threats_list,
            "architecture": {
                "file_type": file_type,
                "resources_count": result['metadata'].get('resources_count', 0),
                "nodes": [],
                "edges": []
            },
            "secrets_found": [],
            "file_type": file_type
        }
        
        # Save to database
        scan_result = ScanResult(
            user_id=current_user.id,
            filename=filename,
            file_hash=hashlib.md5(content.encode()).hexdigest(),
            overall_risk_score=int(overall_risk),
            findings_count=len(threats_list),
            secrets_count=0,
            result_json=json.dumps(response_data)
        )
        db.add(scan_result)
        db.commit()
        db.refresh(scan_result)
        
        response_data["scan_id"] = scan_result.id
        
        return AnalysisResponse(**response_data)
        
    except Exception as e:
        import traceback
        print(f"Analysis error: {e}")
        print(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")


@app.get("/api/history")
async def get_scan_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get scan history for current user"""
    scans = db.query(ScanResult).filter(
        ScanResult.user_id == current_user.id
    ).order_by(ScanResult.created_at.desc()).all()
    
    return [
        {
            "id": scan.id,
            "filename": scan.filename,
            "overall_risk_score": scan.overall_risk_score,
            "findings_count": scan.findings_count,
            "secrets_count": scan.secrets_count,
            "created_at": scan.created_at.isoformat() if scan.created_at else None
        }
        for scan in scans
    ]


@app.get("/api/history/{scan_id}")
async def get_scan_detail(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get detailed scan result by ID"""
    scan = db.query(ScanResult).filter(
        ScanResult.id == scan_id,
        ScanResult.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return json.loads(scan.result_json)


@app.delete("/api/history/{scan_id}")
async def delete_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a scan result"""
    scan = db.query(ScanResult).filter(
        ScanResult.id == scan_id,
        ScanResult.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    db.delete(scan)
    db.commit()
    
    return {"message": "Scan deleted successfully"}


@app.get("/api/health")
async def health_check():
    return {"status": "healthy", "database": "connected"}


# Protected AI Model endpoints
@app.get("/api/ai/status")
async def ai_status(current_user: User = Depends(get_current_user)):
    """Check AI model status"""
    algorithms = [
        "Algorithm 1: YAML Parser and Graph Constructor",
        "Algorithm 2: Rule Engine",
        "Algorithm 3: Risk Scorer",
        "Algorithm 4: Pattern Matcher",
        "Algorithm 5: Logical Reasoning Engine (Forward Chaining)",
        "Algorithm 6: Security NLP & Report Generator"
    ]
    
    processor = IaCProcessor()
    
    return {
        "available": True,
        "algorithms": algorithms,
        "logical_reasoning": {
            "type": "Forward Chaining",
            "rules_count": 8,
            "inference_engine": "Active"
        },
        "supported_formats": processor.get_supported_types(),
        "supported_extensions": processor.get_supported_extensions()
    }


class PDFReportRequest(BaseModel):
    filename: str
    threats: List[Dict[str, Any]]


# NOTE: This endpoint must be defined BEFORE /api/report/pdf/{scan_id}
# to avoid FastAPI matching "generate" as a scan_id
@app.post("/api/report/pdf/generate")
async def generate_pdf_from_data(
    request: PDFReportRequest,
    current_user: User = Depends(get_current_user)
):
    """
    Generate PDF security report directly from analysis data
    Requires authentication
    """
    if not NLP_AVAILABLE:
        raise HTTPException(status_code=503, detail="Report generation service not available")
    
    try:
        # Generate PDF report directly from provided data
        generator = ReportGenerator()
        pdf_bytes = generator.generate_report(
            request.threats,
            request.filename,
            scan_metadata={
                "scanner_version": "1.0.0",
                "generated_at": "2024-01-01T00:00:00"
            }
        )
        
        # Return PDF as downloadable file
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=security_report_{request.filename}.pdf"
            }
        )
        
    except Exception as e:
        import traceback
        print(f"PDF generation error: {e}")
        print(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {str(e)}")


@app.post("/api/report/pdf/{scan_id}")
async def generate_pdf_report(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Generate PDF security report for a saved scan
    Requires authentication
    """
    if not NLP_AVAILABLE:
        raise HTTPException(status_code=503, detail="Report generation service not available")
    
    # Get scan from database
    scan = db.query(ScanResult).filter(
        ScanResult.id == scan_id,
        ScanResult.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    try:
        # Parse scan results
        result_data = json.loads(scan.result_json)
        threats = result_data.get('threats', [])
        filename = scan.filename
        
        # Generate PDF report
        generator = ReportGenerator()
        pdf_bytes = generator.generate_report(
            threats,
            filename,
            scan_metadata={
                "scanner_version": "1.0.0",
                "scan_id": scan_id,
                "scan_date": scan.created_at.isoformat() if scan.created_at else None
            }
        )
        
        # Return PDF as downloadable file
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=security_report_{scan_id}.pdf"
            }
        )
        
    except Exception as e:
        import traceback
        print(f"PDF generation error: {e}")
        print(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {str(e)}")


@app.post("/api/report/json/{scan_id}")
async def generate_json_report(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Generate JSON security report for a scan
    Requires authentication
    """
    if not NLP_AVAILABLE:
        raise HTTPException(status_code=503, detail="Report generation service not available")
    
    # Get scan from database
    scan = db.query(ScanResult).filter(
        ScanResult.id == scan_id,
        ScanResult.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    try:
        # Parse scan results
        result_data = json.loads(scan.result_json)
        threats = result_data.get('threats', [])
        filename = scan.filename
        
        # Generate JSON report
        generator = ReportGenerator()
        json_report = generator.generate_json_report(threats, filename)
        
        return json_report
        
    except Exception as e:
        import traceback
        print(f"JSON report generation error: {e}")
        print(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"Failed to generate JSON report: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

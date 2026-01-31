# Algorithm 1: YAML Parser and Graph Constructor

## Overview

Algorithm 1 serves as the foundational component of the IaC Threat Modeling Scanner, responsible for converting Infrastructure-as-Code (IaC) files into structured, analyzable graph representations. This algorithm bridges the gap between raw configuration files and systematic security analysis by transforming YAML-based service definitions into NetworkX graph structures.

## Purpose and Necessity

The tool requires this algorithm because:

1. **Structured Analysis**: Raw YAML files are text-based and difficult to analyze programmatically for security patterns. Converting them to graphs enables mathematical analysis of component relationships.

2. **Relationship Mapping**: Security vulnerabilities often arise from interactions between components (e.g., an exposed web service connecting to a database). Graph structures naturally represent these relationships.

3. **Scalability**: Graph-based analysis scales efficiently with system complexity, allowing the tool to analyze configurations ranging from simple two-service setups to enterprise microservice architectures.

4. **Academic Rigor**: Graph-based vulnerability analysis is a well-established research area, providing theoretical foundations for the detection methodology.

## Algorithm Description

### Input
- Raw YAML content from Docker Compose or Kubernetes configuration files

### Output
- NetworkX directed graph with annotated nodes and edges
- Service attributes with security classifications
- Trust boundary markings
- Statistical metadata

### Step-by-Step Process

#### Step 1: YAML Parsing
The algorithm parses the YAML content using PyYAML's safe_load function, converting the hierarchical text structure into Python dictionaries. Error handling ensures malformed YAML is reported with descriptive messages.

#### Step 2: Service Attribute Extraction
For each service defined in the configuration, the algorithm extracts security-relevant attributes:

- **Image Information**: Container image name and version tag
- **Network Exposure**: Port bindings and exposure levels (none, internal, external, internet)
- **Privilege Status**: Whether the container runs in privileged mode
- **User Context**: The user account under which the container executes
- **Data Sensitivity**: Classification based on service type (low, medium, high)
- **Resource Constraints**: Presence of CPU and memory limits
- **Capability Additions**: Additional Linux capabilities granted

#### Step 3: Graph Construction
The algorithm constructs a directed graph with three node types:

- **Service Nodes**: Represent containerized applications
- **Network Nodes**: Represent Docker networks
- **Volume Nodes**: Represent persistent storage

#### Step 4: Edge Creation
Relationships between components are modeled as directed edges:

- **connects_to**: Service-to-network attachments
- **mounts**: Service-to-volume attachments
- **depends_on**: Service-to-service dependencies

#### Step 5: Trust Boundary Marking
The algorithm identifies and marks paths that cross trust boundaries, specifically from externally exposed services to sensitive internal services (e.g., databases).

## Key Technical Components

### Data Sensitivity Classification
The algorithm classifies services based on keyword matching:

- **High Sensitivity**: Payment processing, personally identifiable information (PII), authentication services
- **Medium Sensitivity**: Databases, caching layers, message queues
- **Low Sensitivity**: Static web servers, log aggregators

### Exposure Level Determination
Port binding analysis determines exposure:

- **Internet**: Ports 80, 443 (HTTP/HTTPS)
- **External**: High-numbered ports bound to host interfaces
- **Internal**: Container-only ports or internal networks
- **None**: No network exposure

### Graph Serialization
The constructed graph can be exported to JSON format for:
- Storage and caching
- Transmission to frontend visualization components
- Integration with downstream analysis algorithms

## Academic Foundation

This algorithm implements concepts from:

1. **Graph Theory**: Directed graphs for modeling system architecture
2. **Static Analysis**: Parsing code without execution for security assessment
3. **Threat Modeling**: STRIDE and attack tree methodologies that rely on data flow diagrams

## Usage

### Basic Usage
```python
from algorithm1_yaml_parser_graph_constructor import YAMLParserGraphConstructor

algorithm = YAMLParserGraphConstructor()
with open('docker-compose.yml', 'r') as f:
    content = f.read()

graph = algorithm.process(content)
print(f"Services: {graph.statistics['services']}")
print(f"Exposed: {graph.statistics['exposed_services']}")
```

### Training Mode
```python
from algorithm1_yaml_parser_graph_constructor import train_algorithm1

train_algorithm1(
    dataset_path='/path/to/datasets',
    output_dir='/path/to/output/graphs'
)
```

## Output Format

The algorithm produces JSON files with the following structure:

```json
{
  "nodes": [
    {
      "id": "web",
      "type": "service",
      "image": "nginx:1.24",
      "exposed": true,
      "exposure_level": "internet",
      "sensitivity": "low"
    }
  ],
  "edges": [
    {
      "source": "web",
      "target": "frontend",
      "relation": "connects_to",
      "trust_boundary": false
    }
  ],
  "statistics": {
    "total_nodes": 5,
    "total_edges": 4,
    "services": 2,
    "exposed_services": 1
  }
}
```

## Integration with Other Algorithms

Algorithm 1 provides the foundational data structure for:

- **Algorithm 2 (Rule Engine)**: Applies logical rules to graph nodes and edges
- **Algorithm 3 (Risk Scorer)**: Uses graph topology for risk propagation analysis
- **Algorithm 4 (Secret Detector)**: Examines node attributes for credential exposure

## Limitations

1. **Static Analysis Only**: The algorithm analyzes configuration files without runtime context
2. **Docker Compose Focus**: Primary support for Docker Compose; Kubernetes support is partial
3. **No Variable Resolution**: Environment variable interpolation is not performed

## Future Enhancements

1. **Helm Chart Support**: Parse templated Kubernetes configurations
2. **Terraform Support**: Extend to infrastructure provisioning code
3. **Variable Resolution**: Basic environment variable substitution

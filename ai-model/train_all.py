#!/usr/bin/env python3
"""
Master Training Script for IaC Threat Scanner AI Models

Executes all four algorithms in sequence:
1. Algorithm 1: YAML Parser and Graph Constructor
2. Algorithm 2: Rule Engine
3. Algorithm 3: Risk Scoring Heuristic
4. Algorithm 4: Pattern Matcher (Secret Detection)

Datasets Used:
- Vulhub (vulnerable): Primary training for threat detection
- Awesome Compose (secure): Control group for calibration
- Test Cases (WebGoat, DVWA, Juice Shop): Labeled validation
"""

import sys
import json
from pathlib import Path
from datetime import datetime

# Add algorithm paths
sys.path.append(str(Path(__file__).parent / "algorithm1_yaml_parser_graph_constructor" / "src"))
sys.path.append(str(Path(__file__).parent / "algorithm2_rule_engine" / "src"))
sys.path.append(str(Path(__file__).parent / "algorithm3_risk_scorer" / "src"))
sys.path.append(str(Path(__file__).parent / "algorithm4_pattern_matcher" / "src"))


def print_header(title: str):
    """Print formatted section header."""
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70 + "\n")


def print_summary(results: dict):
    """Print training summary."""
    print("\n" + "=" * 70)
    print("  TRAINING COMPLETE - SUMMARY")
    print("=" * 70)
    
    for algo_name, result in results.items():
        status = "SUCCESS" if result else "FAILED"
        print(f"\n{algo_name}: {status}")
        if result:
            print(f"  Output: {result.get('output_paths', {}).get('json_models', 'N/A')}")
    
    print("\n" + "=" * 70)


def main():
    """Execute complete training pipeline."""
    print_header("IaC Threat Scanner - AI Model Training Pipeline")
    print(f"Started at: {datetime.now().isoformat()}")
    
    results = {}
    
    # Algorithm 1: YAML Parser and Graph Constructor
    try:
        print_header("Algorithm 1: YAML Parser and Graph Constructor")
        from algorithm1_yaml_parser_graph_constructor import train_algorithm1
        results["Algorithm 1"] = train_algorithm1()
    except Exception as e:
        print(f"ERROR: Algorithm 1 failed: {e}")
        results["Algorithm 1"] = None
    
    # Algorithm 2: Rule Engine
    try:
        print_header("Algorithm 2: Rule Engine")
        from algorithm2_rule_engine import train_algorithm2
        results["Algorithm 2"] = train_algorithm2()
    except Exception as e:
        print(f"ERROR: Algorithm 2 failed: {e}")
        results["Algorithm 2"] = None
    
    # Algorithm 3: Risk Scoring Heuristic
    try:
        print_header("Algorithm 3: Risk Scoring Heuristic")
        from algorithm3_risk_scorer import train_algorithm3
        results["Algorithm 3"] = train_algorithm3()
    except Exception as e:
        print(f"ERROR: Algorithm 3 failed: {e}")
        results["Algorithm 3"] = None
    
    # Algorithm 4: Pattern Matcher
    try:
        print_header("Algorithm 4: Pattern Matcher (Secret Detection)")
        from algorithm4_pattern_matcher import train_algorithm4
        results["Algorithm 4"] = train_algorithm4()
    except Exception as e:
        print(f"ERROR: Algorithm 4 failed: {e}")
        results["Algorithm 4"] = None
    
    # Print summary
    print_summary(results)
    
    # Save master training log
    log_path = Path(__file__).parent / "training_log.json"
    with open(log_path, 'w') as f:
        json.dump({
            "training_timestamp": datetime.now().isoformat(),
            "results": {k: ("SUCCESS" if v else "FAILED") for k, v in results.items()}
        }, f, indent=2)
    
    print(f"\nTraining log saved to: {log_path}")
    print(f"Completed at: {datetime.now().isoformat()}")


if __name__ == "__main__":
    main()

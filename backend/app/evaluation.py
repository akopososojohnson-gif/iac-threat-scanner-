"""
Evaluation Framework for IaC Threat Scanner
Metrics: Precision, Recall, F1-Score, Accuracy
"""
from typing import List, Dict, Tuple
from dataclasses import dataclass
import json
import time


@dataclass
class EvaluationResult:
    """Results of evaluation"""
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    precision: float
    recall: float
    f1_score: float
    accuracy: float
    processing_time: float


class Evaluator:
    """
    Evaluates the threat detection system against ground truth
    """
    
    def __init__(self):
        self.ground_truth: List[Dict] = []
        self.predictions: List[Dict] = []
    
    def load_ground_truth(self, test_cases: List[Dict]):
        """
        Load ground truth data
        
        test_cases format:
        {
            'file_name': 'test1.yml',
            'expected_threats': [
                {'rule_id': 'RULE-001', 'severity': 'CRITICAL'},
                {'rule_id': 'RULE-008', 'severity': 'HIGH'}
            ]
        }
        """
        self.ground_truth = test_cases
    
    def evaluate_detection(self, 
                          ground_truth_threats: List[Dict],
                          detected_threats: List[Dict]) -> Dict:
        """
        Compare detected threats against ground truth
        
        Returns:
            Dictionary with TP, FP, FN counts
        """
        # Normalize for comparison (by rule_id and service)
        gt_set = set(
            (t.get('rule_id', t.get('rule_name')), t.get('service', 'unknown'))
            for t in ground_truth_threats
        )
        
        pred_set = set(
            (t.get('rule_id', t.get('rule_name')), t.get('service_name', 'unknown'))
            for t in detected_threats
        )
        
        true_positives = len(gt_set & pred_set)
        false_positives = len(pred_set - gt_set)
        false_negatives = len(gt_set - pred_set)
        
        return {
            'true_positives': true_positives,
            'false_positives': false_positives,
            'false_negatives': false_negatives,
            'ground_truth_count': len(gt_set),
            'predicted_count': len(pred_set)
        }
    
    def calculate_metrics(self, 
                         tp: int, 
                         fp: int, 
                         fn: int,
                         tn: int = 0) -> Dict[str, float]:
        """
        Calculate precision, recall, F1, accuracy
        
        Precision = TP / (TP + FP)  -- Of detected threats, how many are real?
        Recall = TP / (TP + FN)     -- Of real threats, how many did we find?
        F1 = 2 * (Precision * Recall) / (Precision + Recall)
        Accuracy = (TP + TN) / (TP + TN + FP + FN)
        """
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        total = tp + tn + fp + fn
        accuracy = (tp + tn) / total if total > 0 else 0.0
        
        return {
            'precision': round(precision, 4),
            'recall': round(recall, 4),
            'f1_score': round(f1, 4),
            'accuracy': round(accuracy, 4)
        }
    
    def run_full_evaluation(self, 
                           test_cases: List[Dict],
                           scanner_function) -> EvaluationResult:
        """
        Run full evaluation on test suite
        
        Args:
            test_cases: List of test cases with ground truth
            scanner_function: Function that takes file content and returns threats
        """
        total_tp = 0
        total_fp = 0
        total_fn = 0
        total_tn = 0
        total_time = 0.0
        
        results_by_category = {
            'privilege_escalation': {'tp': 0, 'fp': 0, 'fn': 0},
            'information_disclosure': {'tp': 0, 'fp': 0, 'fn': 0},
            'credential_exposure': {'tp': 0, 'fp': 0, 'fn': 0},
            'denial_of_service': {'tp': 0, 'fp': 0, 'fn': 0},
            'supply_chain': {'tp': 0, 'fp': 0, 'fn': 0},
        }
        
        for test_case in test_cases:
            print(f"\nEvaluating: {test_case['file_name']}")
            
            # Run scanner
            start_time = time.time()
            detected = scanner_function(test_case['content'])
            elapsed = time.time() - start_time
            total_time += elapsed
            
            # Evaluate
            result = self.evaluate_detection(
                test_case['expected_threats'],
                detected
            )
            
            total_tp += result['true_positives']
            total_fp += result['false_positives']
            total_fn += result['false_negatives']
            
            print(f"  TP: {result['true_positives']}, "
                  f"FP: {result['false_positives']}, "
                  f"FN: {result['false_negatives']}")
            print(f"  Time: {elapsed:.3f}s")
        
        # Calculate final metrics
        metrics = self.calculate_metrics(total_tp, total_fp, total_fn, total_tn)
        
        return EvaluationResult(
            true_positives=total_tp,
            false_positives=total_fp,
            false_negatives=total_fn,
            true_negatives=total_tn,
            precision=metrics['precision'],
            recall=metrics['recall'],
            f1_score=metrics['f1_score'],
            accuracy=metrics['accuracy'],
            processing_time=total_time
        )
    
    def generate_report(self, result: EvaluationResult) -> str:
        """Generate evaluation report"""
        report = f"""
================================================================================
                    IaC THREAT SCANNER - EVALUATION REPORT
================================================================================

CONFUSION MATRIX:
-----------------
                    Predicted
                 Positive  Negative
Actual Positive    {result.true_positives:3d} (TP)    {result.false_negatives:3d} (FN)
       Negative    {result.false_positives:3d} (FP)    {result.true_negatives:3d} (TN)

METRICS:
--------
Precision:  {result.precision:.4f}  ({result.precision*100:.2f}%)
            Of all detected threats, {result.precision*100:.1f}% were real

Recall:     {result.recall:.4f}  ({result.recall*100:.2f}%)
            Found {result.recall*100:.1f}% of all real threats

F1 Score:   {result.f1_score:.4f}
            Harmonic mean of precision and recall

Accuracy:   {result.accuracy:.4f}  ({result.accuracy*100:.2f}%)
            Overall correctness

PERFORMANCE:
------------
Total Processing Time: {result.processing_time:.3f} seconds
Average per file: {result.processing_time/max(1, result.true_positives + result.false_negatives + result.false_positives):.3f} seconds

INTERPRETATION:
---------------
"""
        if result.f1_score >= 0.9:
            report += "Excellent performance! The system is highly accurate.\n"
        elif result.f1_score >= 0.8:
            report += "Good performance. Minor improvements possible.\n"
        elif result.f1_score >= 0.7:
            report += "Acceptable performance. Tuning recommended.\n"
        else:
            report += "Needs improvement. Consider retraining or rule adjustment.\n"
        
        if result.precision < 0.8:
            report += "- High false positive rate: Consider refining rules\n"
        if result.recall < 0.8:
            report += "- High false negative rate: Consider adding more rules\n"
        
        report += "\n================================================================================\n"
        
        return report


# Predefined test cases for evaluation
TEST_SUITE = [
    {
        'file_name': 'vulnerable-compose.yml',
        'description': 'Highly vulnerable configuration',
        'content': '''
version: "3"
services:
  web:
    image: node:latest
    privileged: true
    user: root
    environment:
      - PASSWORD=secret123
    ports:
      - "3000:3000"
  db:
    image: postgres:13
    ports:
      - "5432:5432"
    environment:
      - POSTGRES_PASSWORD=postgres
''',
        'expected_threats': [
            {'rule_id': 'RULE-001', 'service': 'web'},  # privileged
            {'rule_id': 'RULE-002', 'service': 'web'},  # root user
            {'rule_id': 'RULE-008', 'service': 'web'},  # hardcoded password
            {'rule_id': 'RULE-011', 'service': 'web'},  # latest tag
            {'rule_id': 'RULE-004', 'service': 'db'},   # exposed database
            {'rule_id': 'RULE-008', 'service': 'db'},   # hardcoded password
        ]
    },
    {
        'file_name': 'secure-compose.yml',
        'description': 'Secure configuration',
        'content': '''
version: "3"
services:
  web:
    image: node:18.17.0-alpine
    user: "1000:1000"
    environment:
      - PASSWORD_FILE=/run/secrets/password
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 512M
  db:
    image: postgres:15.3
    environment:
      - POSTGRES_PASSWORD_FILE=/run/secrets/db_password
    networks:
      - internal
networks:
  internal:
    internal: true
''',
        'expected_threats': []  # Should find no threats
    },
    {
        'file_name': 'medium-risk.yml',
        'description': 'Medium risk configuration',
        'content': '''
version: "3"
services:
  app:
    image: python:3.9
    environment:
      - DEBUG=1
    ports:
      - "8080:8080"
''',
        'expected_threats': [
            {'rule_id': 'RULE-006', 'service': 'app'},  # debug mode
        ]
    }
]


def run_evaluation(scanner_function):
    """Run full evaluation with test suite"""
    evaluator = Evaluator()
    evaluator.load_ground_truth(TEST_SUITE)
    
    result = evaluator.run_full_evaluation(TEST_SUITE, scanner_function)
    report = evaluator.generate_report(result)
    
    print(report)
    return result

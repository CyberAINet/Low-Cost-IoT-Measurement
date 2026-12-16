#!/usr/bin/env python3
"""
Protocol Entropy Analysis 

This script analyzes the entropy distribution of different protocols and
evaluates entropy thresholds for encryption detection with a ROC curve.
Flows of identified encrypted protocols form the positive class, and all
other flows form the negative class. The input is the raw_data.csv file
written by entropy_analysis.py.
"""

import argparse
import os

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from scipy import stats
from sklearn.metrics import roc_curve, auc


def is_encrypted_protocol(protocol: str) -> bool:
    """Determine if a protocol is encrypted"""
    encrypted_protocols = {
        "HTTPS", "SSH", "TLS", "SSL", "MQTT/TLS", "CoAPS",
        "FTPS", "SFTP", "SMTPS", "IPsec", "WireGuard"
    }
    return any(p in protocol for p in encrypted_protocols)


def protocol_category(protocol: str) -> str:
    """Group flows that have no identified application protocol"""
    return f"{protocol.split(':')[0]} (unidentified)" if ':' in protocol else protocol


def analyze_protocol_entropy(df: pd.DataFrame, output_dir: str):
    """Analyze entropy distribution of different protocols"""
    df['is_encrypted'] = df['protocol'].apply(is_encrypted_protocol)
    
    df['protocol_category'] = df['protocol'].apply(protocol_category)
    
    # Calculate basic statistics for each protocol
    protocol_stats = df.groupby('protocol_category').agg({
        'entropy': ['count', 'mean', 'std', 'min', 'max'],
        'is_encrypted': 'first',
        'payload_size': ['mean', 'std', 'min', 'max']
    }).round(4)
    
    # Add 95% confidence interval
    protocol_stats['entropy', 'ci_95'] = df.groupby('protocol_category')['entropy'].apply(
        lambda x: stats.t.interval(0.95, len(x)-1, loc=x.mean(), scale=stats.sem(x))[1] - x.mean()
        if len(x) > 1 else np.nan
    ).round(4)
    
    # Calculate optimal threshold using ROC
    encrypted_entropy = df[df['is_encrypted']]['entropy']
    non_encrypted_entropy = df[~df['is_encrypted']]['entropy']
    
    y_true = df['is_encrypted']
    y_score = df['entropy']
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    roc_auc = auc(fpr, tpr)
    
    # Find optimal threshold (maximize TPR - FPR)
    optimal_idx = np.argmax(tpr - fpr)
    optimal_threshold = thresholds[optimal_idx]
    
    # Generate visualizations
    # Protocol entropy box plot
    plt.figure(figsize=(15, 8))
    sns.boxplot(x='protocol_category', y='entropy', hue='is_encrypted', data=df)
    plt.axhline(y=optimal_threshold, color='black', linestyle='--', 
                label=f'Optimal Threshold: {optimal_threshold:.4f}')
    plt.title('Protocol Entropy Distribution')
    plt.xlabel('Protocol')
    plt.ylabel('Entropy (bits)')
    plt.xticks(rotation=45)
    plt.legend(title='Is Encrypted')
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'protocol_entropy_boxplot.png'), dpi=300)
    plt.close()
    
    # Entropy distribution comparison
    plt.figure(figsize=(12, 6))
    sns.kdeplot(data=df, x='entropy', hue='is_encrypted', common_norm=False)
    plt.axvline(x=optimal_threshold, color='black', linestyle='--', 
                label=f'Optimal Threshold: {optimal_threshold:.4f}')
    plt.title('Entropy Distribution: Encrypted vs Non-encrypted Protocols')
    plt.xlabel('Entropy (bits)')
    plt.ylabel('Density')
    plt.legend(title='Is Encrypted')
    plt.grid(True, alpha=0.3)
    plt.savefig(os.path.join(output_dir, 'entropy_distribution.png'), dpi=300)
    plt.close()
    
    # ROC curve
    plt.figure(figsize=(8, 8))
    plt.plot(fpr, tpr, color='#0072B2', lw=2, 
             label=f'ROC curve (AUC = {roc_auc:.2f})')
    plt.plot([0, 1], [0, 1], color='gray', lw=2, linestyle='--')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title('ROC Curve for Entropy Threshold')
    plt.legend(loc="lower right")
    plt.grid(True, alpha=0.3)
    plt.savefig(os.path.join(output_dir, 'roc_curve.png'), dpi=300)
    plt.close()
    
    # Save results
    protocol_stats.to_csv(os.path.join(output_dir, 'protocol_entropy_stats.csv'))
    
    # Generate analysis report
    with open(os.path.join(output_dir, 'entropy_analysis_report.txt'), 'w') as f:
        f.write("Entropy Analysis Report\n")
        f.write("=" * 50 + "\n\n")
        
        f.write("1. Protocol Identification Results\n")
        f.write("-" * 30 + "\n")
        protocol_counts = df['protocol_category'].value_counts()
        f.write("Identified Protocol Types:\n")
        for protocol, count in protocol_counts.items():
            f.write(f"- {protocol}: {count} sessions\n")
        f.write("\n")
        
        f.write("2. Optimal Threshold Analysis\n")
        f.write("-" * 30 + "\n")
        f.write(f"Optimal Entropy Threshold: {optimal_threshold:.4f}\n")
        f.write(f"ROC Curve AUC: {roc_auc:.4f}\n")
        f.write(f"At this threshold:\n")
        f.write(f"True Positive Rate: {tpr[optimal_idx]:.4f}\n")
        f.write(f"False Positive Rate: {fpr[optimal_idx]:.4f}\n\n")
        
        f.write("3. Encrypted Protocol Statistics\n")
        f.write("-" * 30 + "\n")
        f.write(f"Mean Entropy: {encrypted_entropy.mean():.4f}\n")
        f.write(f"Standard Deviation: {encrypted_entropy.std():.4f}\n")
        f.write(f"Range: [{encrypted_entropy.min():.4f}, {encrypted_entropy.max():.4f}]\n\n")
        
        f.write("4. Non-encrypted Protocol Statistics\n")
        f.write("-" * 30 + "\n")
        f.write(f"Mean Entropy: {non_encrypted_entropy.mean():.4f}\n")
        f.write(f"Standard Deviation: {non_encrypted_entropy.std():.4f}\n")
        f.write(f"Range: [{non_encrypted_entropy.min():.4f}, {non_encrypted_entropy.max():.4f}]\n\n")
        
        f.write("5. Recommendations\n")
        f.write("-" * 30 + "\n")
        f.write(f"Use {optimal_threshold:.4f} as the entropy threshold for encrypted traffic detection.\n")
        f.write("Traffic with entropy above this threshold is likely encrypted.\n")
    
    return optimal_threshold, protocol_stats


def main():
    parser = argparse.ArgumentParser(description="Evaluate entropy thresholds")
    parser.add_argument("input", help="raw_data.csv written by entropy_analysis.py")
    parser.add_argument("--output", "-o", default="entropy_threshold", help="Output directory")
    args = parser.parse_args()
    os.makedirs(args.output, exist_ok=True)
    
    df = pd.read_csv(args.input)
    print(f"Loaded {len(df)} sessions")
    optimal_threshold, protocol_stats = analyze_protocol_entropy(df, args.output)
    
    print(f"Optimal entropy threshold: {optimal_threshold:.4f} bits ({optimal_threshold / 8:.2f} normalized)")
    print(protocol_stats)
    print(f"Results saved to {args.output}/")


if __name__ == "__main__":
    main()

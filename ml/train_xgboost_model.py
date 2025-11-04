#!/usr/bin/env python3
"""
XGBoost ML Model Training for DDoS Detection
Reads binary feature files and trains classifier
"""

import numpy as np
import struct
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import matplotlib.pyplot as plt

# Feature vector size (must match C code)
ML_FEATURE_COUNT = 50

def read_features(filename):
    """Read binary feature file"""
    features = []
    labels = []
    
    with open(filename, 'rb') as f:
        while True:
            # Each record: 50 floats + 1 int64 (timestamp) + 1 int (anomaly_flag)
            data = f.read(50 * 4 + 8 + 4)  # 50*4 bytes for floats, 8 for timestamp, 4 for anomaly
            if not data:
                break
            
            # Unpack feature vector
            feat = struct.unpack('50f', data[:200])
            timestamp = struct.unpack('q', data[200:208])[0]
            anomaly = struct.unpack('i', data[208:212])[0]
            
            features.append(feat)
            labels.append(1 if anomaly > 0 else 0)
    
    return np.array(features), np.array(labels)

def train_model(features, labels):
    """Train XGBoost classifier"""
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=labels
    )
    
    print(f"Training samples: {len(X_train)}")
    print(f"Testing samples: {len(X_test)}")
    print(f"Attack ratio: {np.sum(labels)/len(labels)*100:.1f}%")
    
    # Train XGBoost
    model = xgb.XGBClassifier(
        max_depth=10,
        n_estimators=200,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        random_state=42,
        eval_metric='logloss'
    )
    
    model.fit(X_train, y_train, 
              eval_set=[(X_test, y_test)],
              verbose=True)
    
    # Evaluate
    y_pred = model.predict(X_test)
    
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Normal', 'Attack']))
    
    print("\nConfusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(cm)
    
    # Feature importance
    importance = model.feature_importances_
    top_features = np.argsort(importance)[-10:]
    
    print("\nTop 10 Most Important Features:")
    for idx in top_features[::-1]:
        print(f"  Feature {idx}: {importance[idx]:.4f}")
    
    # Plot feature importance
    plt.figure(figsize=(10, 6))
    plt.barh(range(len(top_features)), importance[top_features])
    plt.yticks(range(len(top_features)), [f"F{i}" for i in top_features])
    plt.xlabel('Importance')
    plt.title('Top 10 Feature Importance')
    plt.tight_layout()
    plt.savefig('/local/ml_models/feature_importance.png')
    print("\n✓ Feature importance plot saved")
    
    return model

def main():
    print("=" * 60)
    print("XGBoost DDoS Detection Model Training")
    print("=" * 60)
    
    # Read features
    print("\n[1/3] Reading features from /local/logs/ml_features.bin...")
    features, labels = read_features('/local/logs/ml_features.bin')
    
    print(f"✓ Loaded {len(features)} samples")
    print(f"  Feature dimensions: {features.shape}")
    print(f"  Label distribution: {np.bincount(labels)}")
    
    # Train model
    print("\n[2/3] Training XGBoost model...")
    model = train_model(features, labels)
    
    # Save model
    print("\n[3/3] Saving model...")
    joblib.dump(model, '/local/ml_models/xgboost_ddos_detector.pkl')
    print("✓ Model saved to /local/ml_models/xgboost_ddos_detector.pkl")
    
    print("\n" + "=" * 60)
    print("Training Complete!")
    print("=" * 60)

if __name__ == '__main__':
    main()

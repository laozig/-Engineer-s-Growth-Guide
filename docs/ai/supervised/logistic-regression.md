# 逻辑回归 (Logistic Regression)

逻辑回归是一种常用的分类算法，尽管名称中包含"回归"，但它实际上是一种用于解决二分类问题的监督学习方法。本文将详细介绍逻辑回归的原理、实现方法和实际应用。

## 目录
- [基本概念](#基本概念)
- [数学原理](#数学原理)
- [Python实现](#python实现)
- [模型评估](#模型评估)
- [实际应用案例](#实际应用案例)
- [优化技巧](#优化技巧)
- [多分类问题](#多分类问题)

## 基本概念

逻辑回归是一种用于预测二元结果（如是/否、1/0、真/假）的统计模型。它通过Sigmoid函数将线性回归的输出转换为概率值（0到1之间）。

### Sigmoid函数

Sigmoid函数是逻辑回归的核心，它将任意实数映射到(0,1)区间：

```python
sigmoid(z) = 1 / (1 + e^(-z))
```

其中z是线性函数：z = w₁x₁ + w₂x₂ + ... + wₙxₙ + b

### 决策边界

当sigmoid函数的输出大于等于0.5时，预测为类别1；小于0.5时，预测为类别0。这相当于：
- 当z ≥ 0时，预测为类别1
- 当z < 0时，预测为类别0

## 数学原理

### 概率解释

逻辑回归模型输出的是样本属于类别1的概率：

```
P(y=1|x) = sigmoid(w·x + b)
P(y=0|x) = 1 - P(y=1|x)
```

### 损失函数

逻辑回归使用对数损失函数（Log Loss）或交叉熵损失（Cross-Entropy Loss）：

```python
L(y, ŷ) = -[y·log(ŷ) + (1-y)·log(1-ŷ)]
```

其中：
- y是实际标签（0或1）
- ŷ是预测概率

对于整个数据集，损失函数为：

```python
J(w,b) = (-1/m) * Σ[y·log(ŷ) + (1-y)·log(1-ŷ)]
```

### 梯度下降

通过梯度下降最小化损失函数：

```python
∂J/∂w = (1/m) * Σ[(ŷ - y)·x]
∂J/∂b = (1/m) * Σ(ŷ - y)
```

更新规则：
```python
w = w - α * ∂J/∂w
b = b - α * ∂J/∂b
```

其中α是学习率。

## Python实现

### 使用Numpy实现逻辑回归

```python
import numpy as np

class LogisticRegression:
    def __init__(self, learning_rate=0.01, n_iterations=1000):
        self.learning_rate = learning_rate
        self.n_iterations = n_iterations
        self.weights = None
        self.bias = None
        
    def sigmoid(self, z):
        return 1 / (1 + np.exp(-z))
        
    def fit(self, X, y):
        # 初始化参数
        n_samples, n_features = X.shape
        self.weights = np.zeros(n_features)
        self.bias = 0
        
        # 梯度下降
        for _ in range(self.n_iterations):
            # 线性模型
            linear_model = np.dot(X, self.weights) + self.bias
            # 应用sigmoid函数
            y_predicted = self.sigmoid(linear_model)
            
            # 计算梯度
            dw = (1/n_samples) * np.dot(X.T, (y_predicted - y))
            db = (1/n_samples) * np.sum(y_predicted - y)
            
            # 更新参数
            self.weights -= self.learning_rate * dw
            self.bias -= self.learning_rate * db
    
    def predict_probability(self, X):
        linear_model = np.dot(X, self.weights) + self.bias
        return self.sigmoid(linear_model)
        
    def predict(self, X, threshold=0.5):
        probabilities = self.predict_probability(X)
        return [1 if p >= threshold else 0 for p in probabilities]
```

### 使用scikit-learn实现

```python
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

# 准备数据
X = np.array([[1, 2], [2, 3], [3, 4], [4, 5], [5, 6]])
y = np.array([0, 0, 0, 1, 1])

# 划分训练集和测试集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 特征缩放
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# 创建和训练模型
model = LogisticRegression(random_state=42)
model.fit(X_train_scaled, y_train)

# 预测
y_pred = model.predict(X_test_scaled)
y_prob = model.predict_proba(X_test_scaled)  # 获取概率
```

## 模型评估

### 评估指标

1. 准确率（Accuracy）
```python
from sklearn.metrics import accuracy_score
accuracy = accuracy_score(y_test, y_pred)
```

2. 混淆矩阵（Confusion Matrix）
```python
from sklearn.metrics import confusion_matrix
cm = confusion_matrix(y_test, y_pred)
```

3. 精确率（Precision）、召回率（Recall）和F1分数
```python
from sklearn.metrics import classification_report
report = classification_report(y_test, y_pred)
```

4. ROC曲线和AUC
```python
from sklearn.metrics import roc_curve, auc
fpr, tpr, thresholds = roc_curve(y_test, y_prob[:, 1])
roc_auc = auc(fpr, tpr)

# 绘制ROC曲线
import matplotlib.pyplot as plt
plt.figure()
plt.plot(fpr, tpr, label=f'ROC曲线 (AUC = {roc_auc:.2f})')
plt.plot([0, 1], [0, 1], 'k--')
plt.xlabel('假阳性率')
plt.ylabel('真阳性率')
plt.title('ROC曲线')
plt.legend(loc='lower right')
plt.show()
```

## 实际应用案例

### 信用卡欺诈检测示例

```python
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score

# 加载数据
data = pd.read_csv('credit_card_data.csv')

# 处理不平衡数据
fraud = data[data['Class'] == 1]
non_fraud = data[data['Class'] == 0].sample(n=len(fraud)*3, random_state=42)
balanced_data = pd.concat([fraud, non_fraud])

# 特征和目标变量
X = balanced_data.drop('Class', axis=1)
y = balanced_data['Class']

# 划分数据集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# 标准化特征
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# 训练模型
model = LogisticRegression(class_weight='balanced', random_state=42)
model.fit(X_train_scaled, y_train)

# 预测
y_pred = model.predict(X_test_scaled)
y_prob = model.predict_proba(X_test_scaled)[:, 1]

# 评估模型
print("混淆矩阵:")
print(confusion_matrix(y_test, y_pred))
print("\n分类报告:")
print(classification_report(y_test, y_pred))
print(f"\nROC AUC分数: {roc_auc_score(y_test, y_prob):.4f}")

# 特征重要性
feature_importance = pd.DataFrame({
    '特征': X.columns,
    '重要性': np.abs(model.coef_[0])
})
feature_importance = feature_importance.sort_values('重要性', ascending=False)
print("\n特征重要性:")
print(feature_importance.head(10))
```

## 优化技巧

### 1. 特征工程
- 特征缩放（标准化或归一化）
- 处理缺失值
- 特征选择
- 处理类别型特征（独热编码）

### 2. 正则化
使用L1（Lasso）或L2（Ridge）正则化防止过拟合：

```python
# L1正则化（产生稀疏解）
model_l1 = LogisticRegression(penalty='l1', solver='liblinear', C=1.0)

# L2正则化（默认）
model_l2 = LogisticRegression(penalty='l2', C=1.0)
```

其中C是正则化强度的倒数，C越小，正则化越强。

### 3. 类别不平衡处理
- 使用class_weight参数
```python
model = LogisticRegression(class_weight='balanced')
```

- 过采样（SMOTE）
```python
from imblearn.over_sampling import SMOTE
smote = SMOTE(random_state=42)
X_resampled, y_resampled = smote.fit_resample(X, y)
```

- 欠采样
```python
from imblearn.under_sampling import RandomUnderSampler
rus = RandomUnderSampler(random_state=42)
X_resampled, y_resampled = rus.fit_resample(X, y)
```

## 多分类问题

逻辑回归可以扩展到多分类问题，常用的策略有：

### 1. 一对多（One-vs-Rest）
为每个类别训练一个二元分类器，预测时选择概率最高的类别。

```python
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier

model = OneVsRestClassifier(LogisticRegression())
model.fit(X_train, y_train)
```

### 2. 多项式逻辑回归（Softmax回归）
直接使用多项式损失函数训练模型。

```python
model = LogisticRegression(multi_class='multinomial', solver='lbfgs')
model.fit(X_train, y_train)
```

## 常见问题与解决方案

1. 过拟合
   - 增加训练数据
   - 使用正则化
   - 减少特征数量

2. 特征共线性
   - 使用L1正则化
   - 使用主成分分析（PCA）
   - 删除高度相关的特征

3. 不平衡数据集
   - 调整类别权重
   - 使用过采样或欠采样
   - 使用F1分数、AUC等更合适的评估指标

## 参考资料

1. 《统计学习方法》- 李航
2. scikit-learn官方文档
3. 《机器学习实战》- Peter Harrington
4. 《Pattern Recognition and Machine Learning》- Christopher Bishop 
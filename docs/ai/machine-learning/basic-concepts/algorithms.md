# 机器学习算法基础

本文介绍机器学习中最基础和常用的算法，包括它们的原理、特点、优缺点和实现方法。

## 线性回归 (Linear Regression)

线性回归是最基础的监督学习算法，用于预测连续值。

### 原理
- 假设目标变量与特征之间存在线性关系
- 通过最小化均方误差来找到最优参数
- 可以使用梯度下降或正规方程求解

### 数学表达
- 预测函数：y = wx + b
- 损失函数：MSE = 1/n * Σ(y_pred - y_true)²
- 参数更新：w = w - α * ∂MSE/∂w

### 实现示例
```python
from sklearn.linear_model import LinearRegression
import numpy as np

# 创建样本数据
X = np.random.rand(100, 1)
y = 2 * X + 1 + np.random.randn(100, 1) * 0.1

# 训练模型
model = LinearRegression()
model.fit(X, y)

# 预测
y_pred = model.predict(X)
```

## 逻辑回归 (Logistic Regression)

逻辑回归用于二分类问题，实际上是线性回归加上sigmoid函数。

### 原理
- 使用sigmoid函数将线性输出转换为概率
- 通过最大似然估计优化参数
- 决策边界是线性的

### 数学表达
- sigmoid函数：σ(z) = 1 / (1 + e^(-z))
- 预测函数：P(y=1|x) = σ(wx + b)
- 损失函数：CrossEntropy = -Σ(y*log(p) + (1-y)*log(1-p))

### 实现示例
```python
from sklearn.linear_model import LogisticRegression

# 训练模型
model = LogisticRegression()
model.fit(X, y)

# 预测概率
y_prob = model.predict_proba(X)
```

## 决策树 (Decision Tree)

决策树通过一系列问题将数据划分为不同类别。

### 原理
- 通过信息增益或基尼系数选择最佳分裂点
- 递归构建树结构
- 可用于分类和回归

### 关键概念
1. **分裂标准**
   - 信息增益
   - 基尼系数
   - 方差减少

2. **剪枝方法**
   - 预剪枝
   - 后剪枝

### 实现示例
```python
from sklearn.tree import DecisionTreeClassifier

# 创建并训练模型
model = DecisionTreeClassifier(
    max_depth=3,
    min_samples_split=5,
    criterion='gini'
)
model.fit(X, y)

# 可视化决策树
from sklearn.tree import plot_tree
plot_tree(model, feature_names=feature_names)
```

## 支持向量机 (SVM)

SVM通过寻找最大间隔超平面来分类数据。

### 原理
- 寻找最大间隔超平面
- 使用核技巧处理非线性问题
- 支持分类和回归

### 核函数类型
1. 线性核
2. 多项式核
3. RBF核
4. Sigmoid核

### 实现示例
```python
from sklearn.svm import SVC

# 创建并训练模型
model = SVC(
    kernel='rbf',
    C=1.0,
    gamma='scale'
)
model.fit(X, y)
```

## 神经网络基础

神经网络通过多层非线性变换学习复杂模式。

### 基本组件
1. **神经元**
   - 输入
   - 权重
   - 偏置
   - 激活函数

2. **层**
   - 输入层
   - 隐藏层
   - 输出层

### 激活函数
1. ReLU: f(x) = max(0, x)
2. Sigmoid: f(x) = 1 / (1 + e^(-x))
3. Tanh: f(x) = (e^x - e^(-x)) / (e^x + e^(-x))

### 实现示例
```python
from sklearn.neural_network import MLPClassifier

# 创建并训练模型
model = MLPClassifier(
    hidden_layer_sizes=(100, 50),
    activation='relu',
    solver='adam',
    max_iter=1000
)
model.fit(X, y)
```

## 集成学习

集成学习通过组合多个基学习器提高性能。

### 主要方法
1. **Bagging**
   - 随机森林
   - 并行训练
   - 降低方差

2. **Boosting**
   - AdaBoost
   - Gradient Boosting
   - XGBoost
   - LightGBM

### 实现示例
```python
from sklearn.ensemble import RandomForestClassifier

# 随机森林
rf_model = RandomForestClassifier(
    n_estimators=100,
    max_depth=3,
    random_state=42
)
rf_model.fit(X, y)

from sklearn.ensemble import GradientBoostingClassifier

# Gradient Boosting
gb_model = GradientBoostingClassifier(
    n_estimators=100,
    learning_rate=0.1,
    max_depth=3
)
gb_model.fit(X, y)
```

## 算法选择指南

### 考虑因素
1. **数据特征**
   - 数据量
   - 特征数量
   - 数据类型
   - 缺失值情况

2. **问题类型**
   - 分类/回归
   - 线性/非线性
   - 二分类/多分类

3. **性能要求**
   - 训练速度
   - 预测速度
   - 内存消耗
   - 可解释性

### 常见场景推荐

1. **小数据集，线性问题**
   - 线性回归
   - 逻辑回归
   - 线性SVM

2. **中等数据集，非线性问题**
   - 决策树
   - 随机森林
   - 核SVM

3. **大数据集，复杂问题**
   - 神经网络
   - XGBoost
   - LightGBM

4. **需要可解释性**
   - 决策树
   - 线性模型
   - 规则学习

5. **计算资源受限**
   - 朴素贝叶斯
   - 线性模型
   - KNN 
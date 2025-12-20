# 线性回归 (Linear Regression)

线性回归是最基础且应用广泛的监督学习算法之一。本文将详细介绍线性回归的原理、实现方法和实际应用。

## 目录
- [基本概念](#基本概念)
- [数学原理](#数学原理)
- [Python实现](#python实现)
- [模型评估](#模型评估)
- [实际应用案例](#实际应用案例)
- [优化技巧](#优化技巧)

## 基本概念

线性回归用于预测连续的数值型输出，其核心思想是找到一个线性函数来拟合输入特征与输出目标之间的关系。

### 简单线性回归
简单线性回归只有一个自变量：
```python
y = wx + b
```
其中：
- y 是预测值
- x 是输入特征
- w 是权重（斜率）
- b 是偏置项（截距）

### 多元线性回归
多元线性回归有多个自变量：
```python
y = w₁x₁ + w₂x₂ + ... + wₙxₙ + b
```

## 数学原理

### 损失函数
使用均方误差（MSE）作为损失函数：

```python
MSE = (1/n) * Σ(y_pred - y_true)²
```

### 梯度下降
通过梯度下降最小化损失函数：

1. 计算损失函数对各参数的偏导数
2. 更新参数：
   ```python
   w = w - α * ∂MSE/∂w
   b = b - α * ∂MSE/∂b
   ```
   其中 α 是学习率

## Python实现

### 使用Numpy实现简单线性回归

```python
import numpy as np

class SimpleLinearRegression:
    def __init__(self, learning_rate=0.01, n_iterations=1000):
        self.learning_rate = learning_rate
        self.n_iterations = n_iterations
        self.weights = None
        self.bias = None
        
    def fit(self, X, y):
        n_samples = len(X)
        self.weights = 0
        self.bias = 0
        
        for _ in range(self.n_iterations):
            # 前向传播
            y_pred = self.weights * X + self.bias
            
            # 计算梯度
            dw = (2/n_samples) * np.sum(X * (y_pred - y))
            db = (2/n_samples) * np.sum(y_pred - y)
            
            # 更新参数
            self.weights -= self.learning_rate * dw
            self.bias -= self.learning_rate * db
            
    def predict(self, X):
        return self.weights * X + self.bias
```

### 使用scikit-learn实现

```python
from sklearn.linear_model import LinearRegression
from sklearn.model_selection import train_test_split

# 准备数据
X = np.array([[1], [2], [3], [4], [5]])
y = np.array([2, 4, 6, 8, 10])

# 划分训练集和测试集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 创建和训练模型
model = LinearRegression()
model.fit(X_train, y_train)

# 预测
y_pred = model.predict(X_test)
```

## 模型评估

### 评估指标

1. 均方误差（MSE）
```python
from sklearn.metrics import mean_squared_error
mse = mean_squared_error(y_true, y_pred)
```

2. R²分数
```python
from sklearn.metrics import r2_score
r2 = r2_score(y_true, y_pred)
```

### 交叉验证
```python
from sklearn.model_selection import cross_val_score

scores = cross_val_score(model, X, y, cv=5, scoring='r2')
print(f"交叉验证R²分数: {scores.mean():.2f} (+/- {scores.std() * 2:.2f})")
```

## 实际应用案例

### 房价预测示例

```python
import pandas as pd
from sklearn.linear_model import LinearRegression
from sklearn.preprocessing import StandardScaler

# 加载数据
data = pd.read_csv('house_prices.csv')

# 特征选择
features = ['square_feet', 'bedrooms', 'bathrooms']
X = data[features]
y = data['price']

# 数据标准化
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# 划分数据集
X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2)

# 训练模型
model = LinearRegression()
model.fit(X_train, y_train)

# 评估模型
train_score = model.score(X_train, y_train)
test_score = model.score(X_test, y_test)

print(f"训练集R²分数: {train_score:.2f}")
print(f"测试集R²分数: {test_score:.2f}")

# 特征重要性
for feature, coef in zip(features, model.coef_):
    print(f"{feature}: {coef:.2f}")
```

## 优化技巧

### 1. 特征工程
- 处理缺失值
- 特征缩放
- 处理异常值
- 特征选择

### 2. 正则化
使用Ridge回归（L2正则化）或Lasso回归（L1正则化）防止过拟合：

```python
from sklearn.linear_model import Ridge, Lasso

# Ridge回归
ridge = Ridge(alpha=1.0)
ridge.fit(X_train, y_train)

# Lasso回归
lasso = Lasso(alpha=1.0)
lasso.fit(X_train, y_train)
```

### 3. 学习率调整
- 使用网格搜索找到最优超参数
```python
from sklearn.model_selection import GridSearchCV

parameters = {'alpha': [0.001, 0.01, 0.1, 1, 10]}
ridge = Ridge()
grid_search = GridSearchCV(ridge, parameters, cv=5)
grid_search.fit(X_train, y_train)

print(f"最优参数: {grid_search.best_params_}")
```

## 常见问题与解决方案

1. 过拟合
   - 增加训练数据
   - 使用正则化
   - 减少特征数量

2. 欠拟合
   - 增加特征
   - 增加模型复杂度
   - 减少正则化强度

3. 特征共线性
   - 使用主成分分析（PCA）
   - 删除高度相关的特征
   - 使用正则化

## 参考资料

1. 《统计学习方法》- 李航
2. scikit-learn官方文档
3. 《机器学习实战》- Peter Harrington 
# 模型评估

模型评估是机器学习中的关键环节，它帮助我们了解模型的性能和泛化能力。本文详细介绍模型评估的方法、指标和最佳实践。

## 目录

1. [数据集划分](#数据集划分)
2. [评估指标](#评估指标)
3. [交叉验证](#交叉验证)
4. [学习曲线](#学习曲线)
5. [模型诊断](#模型诊断)
6. [超参数调优](#超参数调优)

## 数据集划分

### 训练集、验证集和测试集

```python
from sklearn.model_selection import train_test_split

# 首先划分训练集和测试集
X_train_full, X_test, y_train_full, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42)

# 从训练集中划分出验证集
X_train, X_val, y_train, y_val = train_test_split(
    X_train_full, y_train_full, test_size=0.25, random_state=42)
```

### 分层划分（用于分类问题）

```python
# 保持类别比例的分层划分
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42)
```

## 评估指标

### 分类问题指标

1. **准确率 (Accuracy)**
```python
from sklearn.metrics import accuracy_score

accuracy = accuracy_score(y_true, y_pred)
print(f"Accuracy: {accuracy:.3f}")
```

2. **精确率 (Precision) 和召回率 (Recall)**
```python
from sklearn.metrics import precision_score, recall_score, precision_recall_curve

# 计算精确率和召回率
precision = precision_score(y_true, y_pred, average='weighted')
recall = recall_score(y_true, y_pred, average='weighted')

# 绘制PR曲线
precision_curve, recall_curve, _ = precision_recall_curve(y_true, y_pred_proba)
plt.plot(recall_curve, precision_curve)
plt.xlabel('Recall')
plt.ylabel('Precision')
plt.title('Precision-Recall Curve')
```

3. **F1分数**
```python
from sklearn.metrics import f1_score

f1 = f1_score(y_true, y_pred, average='weighted')
print(f"F1 Score: {f1:.3f}")
```

4. **混淆矩阵**
```python
from sklearn.metrics import confusion_matrix
import seaborn as sns

# 计算混淆矩阵
cm = confusion_matrix(y_true, y_pred)

# 可视化混淆矩阵
plt.figure(figsize=(8, 6))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
plt.xlabel('Predicted')
plt.ylabel('Actual')
plt.title('Confusion Matrix')
```

5. **ROC曲线和AUC**
```python
from sklearn.metrics import roc_curve, auc

# 计算ROC曲线
fpr, tpr, _ = roc_curve(y_true, y_pred_proba)
roc_auc = auc(fpr, tpr)

# 绘制ROC曲线
plt.figure(figsize=(8, 6))
plt.plot(fpr, tpr, label=f'ROC curve (AUC = {roc_auc:.2f})')
plt.plot([0, 1], [0, 1], 'k--')
plt.xlabel('False Positive Rate')
plt.ylabel('True Positive Rate')
plt.title('ROC Curve')
plt.legend()
```

### 回归问题指标

1. **均方误差 (MSE) 和均方根误差 (RMSE)**
```python
from sklearn.metrics import mean_squared_error
import numpy as np

mse = mean_squared_error(y_true, y_pred)
rmse = np.sqrt(mse)
print(f"MSE: {mse:.3f}")
print(f"RMSE: {rmse:.3f}")
```

2. **平均绝对误差 (MAE)**
```python
from sklearn.metrics import mean_absolute_error

mae = mean_absolute_error(y_true, y_pred)
print(f"MAE: {mae:.3f}")
```

3. **R方分数**
```python
from sklearn.metrics import r2_score

r2 = r2_score(y_true, y_pred)
print(f"R² Score: {r2:.3f}")
```

## 交叉验证

### K折交叉验证

```python
from sklearn.model_selection import cross_val_score, KFold

# 基本K折交叉验证
cv_scores = cross_val_score(model, X, y, cv=5)
print(f"CV Scores: {cv_scores}")
print(f"Average CV Score: {cv_scores.mean():.3f} (+/- {cv_scores.std() * 2:.3f})")

# 自定义K折交叉验证
kfold = KFold(n_splits=5, shuffle=True, random_state=42)
cv_scores = cross_val_score(model, X, y, cv=kfold)
```

### 分层K折交叉验证

```python
from sklearn.model_selection import StratifiedKFold

# 分层K折交叉验证
skfold = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
cv_scores = cross_val_score(model, X, y, cv=skfold)
```

### 时间序列交叉验证

```python
from sklearn.model_selection import TimeSeriesSplit

# 时间序列交叉验证
tscv = TimeSeriesSplit(n_splits=5)
cv_scores = cross_val_score(model, X, y, cv=tscv)
```

## 学习曲线

### 训练曲线

```python
from sklearn.model_selection import learning_curve

# 计算学习曲线
train_sizes, train_scores, val_scores = learning_curve(
    model, X, y,
    train_sizes=np.linspace(0.1, 1.0, 10),
    cv=5,
    n_jobs=-1
)

# 计算平均值和标准差
train_mean = np.mean(train_scores, axis=1)
train_std = np.std(train_scores, axis=1)
val_mean = np.mean(val_scores, axis=1)
val_std = np.std(val_scores, axis=1)

# 绘制学习曲线
plt.figure(figsize=(10, 6))
plt.plot(train_sizes, train_mean, label='Training score')
plt.plot(train_sizes, val_mean, label='Cross-validation score')
plt.fill_between(train_sizes, train_mean - train_std, train_mean + train_std, alpha=0.1)
plt.fill_between(train_sizes, val_mean - val_std, val_mean + val_std, alpha=0.1)
plt.xlabel('Training Examples')
plt.ylabel('Score')
plt.title('Learning Curve')
plt.legend(loc='best')
```

### 验证曲线

```python
from sklearn.model_selection import validation_curve

# 计算验证曲线
param_range = np.logspace(-6, -1, 5)
train_scores, val_scores = validation_curve(
    model, X, y,
    param_name="param",
    param_range=param_range,
    cv=5
)

# 绘制验证曲线
plt.figure(figsize=(10, 6))
plt.semilogx(param_range, np.mean(train_scores, axis=1), label='Training score')
plt.semilogx(param_range, np.mean(val_scores, axis=1), label='Cross-validation score')
plt.xlabel('Parameter')
plt.ylabel('Score')
plt.title('Validation Curve')
plt.legend(loc='best')
```

## 模型诊断

### 残差分析（回归问题）

```python
# 计算残差
residuals = y_true - y_pred

# 残差图
plt.figure(figsize=(10, 6))
plt.scatter(y_pred, residuals)
plt.axhline(y=0, color='r', linestyle='--')
plt.xlabel('Predicted Values')
plt.ylabel('Residuals')
plt.title('Residual Plot')

# Q-Q图
from scipy import stats
plt.figure(figsize=(10, 6))
stats.probplot(residuals, dist="norm", plot=plt)
plt.title('Q-Q Plot')
```

### 偏差-方差分解

```python
from sklearn.model_selection import cross_validate

# 计算偏差和方差
cv_results = cross_validate(model, X, y, cv=5,
                          return_train_score=True,
                          return_estimator=True)

# 分析结果
train_scores = cv_results['train_score']
test_scores = cv_results['test_score']
bias = 1 - np.mean(train_scores)
variance = np.std(test_scores)

print(f"Bias: {bias:.3f}")
print(f"Variance: {variance:.3f}")
```

## 超参数调优

### 网格搜索

```python
from sklearn.model_selection import GridSearchCV

# 定义参数网格
param_grid = {
    'C': [0.1, 1, 10],
    'kernel': ['rbf', 'linear'],
    'gamma': ['scale', 'auto']
}

# 执行网格搜索
grid_search = GridSearchCV(
    model,
    param_grid,
    cv=5,
    scoring='accuracy',
    n_jobs=-1,
    verbose=1
)
grid_search.fit(X, y)

# 输出最佳参数和得分
print("Best parameters:", grid_search.best_params_)
print("Best cross-validation score:", grid_search.best_score_)
```

### 随机搜索

```python
from sklearn.model_selection import RandomizedSearchCV
from scipy.stats import uniform, randint

# 定义参数分布
param_distributions = {
    'C': uniform(0.1, 10),
    'kernel': ['rbf', 'linear'],
    'gamma': uniform(0.1, 1)
}

# 执行随机搜索
random_search = RandomizedSearchCV(
    model,
    param_distributions,
    n_iter=100,
    cv=5,
    scoring='accuracy',
    n_jobs=-1,
    verbose=1
)
random_search.fit(X, y)
```

### 贝叶斯优化

```python
from skopt import BayesSearchCV

# 定义搜索空间
search_spaces = {
    'C': (1e-6, 1e+6, 'log-uniform'),
    'gamma': (1e-6, 1e+1, 'log-uniform'),
    'kernel': ['rbf', 'linear']
}

# 执行贝叶斯优化
bayes_search = BayesSearchCV(
    model,
    search_spaces,
    n_iter=50,
    cv=5,
    n_jobs=-1,
    verbose=1
)
bayes_search.fit(X, y)
```

## 最佳实践

1. **评估流程**
   - 始终保持测试集的独立性
   - 使用交叉验证评估模型稳定性
   - 选择合适的评估指标
   - 考虑业务需求和成本

2. **数据处理**
   - 在划分数据集之前进行特征工程
   - 使用分层抽样保持类别分布
   - 处理数据不平衡问题

3. **模型选择**
   - 从简单模型开始
   - 使用网格搜索或随机搜索调参
   - 考虑模型复杂度和计算成本

4. **结果报告**
   - 报告完整的评估指标
   - 包含置信区间
   - 可视化结果
   - 记录实验过程和参数

## 注意事项

1. **避免数据泄露**
   - 保持测试集的独立性
   - 在正确的数据集上拟合转换器
   - 使用管道封装所有转换

2. **处理过拟合**
   - 使用交叉验证
   - 观察学习曲线
   - 应用正则化
   - 简化模型

3. **评估指标选择**
   - 考虑数据分布
   - 考虑业务目标
   - 使用多个互补指标
   - 权衡不同指标的重要性 
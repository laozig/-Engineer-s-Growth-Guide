# 模型评估

模型评估是机器学习中的关键环节，它帮助我们了解模型的性能和泛化能力。本文将详细介绍模型评估的方法、指标和最佳实践。

## 数据集划分

### 训练集、验证集和测试集

数据集通常被划分为三个部分：

1. **训练集 (Training Set)**
   - 用于模型训练
   - 通常占总数据的60-80%
   - 模型直接学习这部分数据

2. **验证集 (Validation Set)**
   - 用于模型选择和超参数调优
   - 通常占总数据的10-20%
   - 不参与训练过程

3. **测试集 (Test Set)**
   - 用于最终模型评估
   - 通常占总数据的10-20%
   - 完全独立于训练过程

### 划分方法

1. **简单随机划分**
```python
from sklearn.model_selection import train_test_split

# 首先划分训练集和测试集
X_train_full, X_test, y_train_full, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42)

# 再从训练集中划分出验证集
X_train, X_val, y_train, y_val = train_test_split(
    X_train_full, y_train_full, test_size=0.25, random_state=42)
```

2. **分层划分**
```python
# 用于分类问题，保持类别比例
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42)
```

## 交叉验证

### K折交叉验证 (K-Fold Cross Validation)

将数据集分成K个相等的部分，每次用K-1份作为训练集，1份作为验证集。

```python
from sklearn.model_selection import KFold, cross_val_score

kfold = KFold(n_splits=5, shuffle=True, random_state=42)
scores = cross_val_score(model, X, y, cv=kfold)
```

### 分层K折交叉验证

```python
from sklearn.model_selection import StratifiedKFold

skfold = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
scores = cross_val_score(model, X, y, cv=skfold)
```

## 评估指标

### 分类问题指标

1. **准确率 (Accuracy)**
   - 正确预测的样本比例
   - 适用于类别平衡的问题
```python
from sklearn.metrics import accuracy_score
accuracy = accuracy_score(y_true, y_pred)
```

2. **精确率 (Precision) 和召回率 (Recall)**
   - 精确率：正确预测的正样本占所有预测为正的比例
   - 召回率：正确预测的正样本占所有实际为正的比例
```python
from sklearn.metrics import precision_score, recall_score
precision = precision_score(y_true, y_pred)
recall = recall_score(y_true, y_pred)
```

3. **F1分数**
   - 精确率和召回率的调和平均
```python
from sklearn.metrics import f1_score
f1 = f1_score(y_true, y_pred)
```

4. **混淆矩阵**
```python
from sklearn.metrics import confusion_matrix
cm = confusion_matrix(y_true, y_pred)
```

5. **ROC曲线和AUC**
```python
from sklearn.metrics import roc_curve, auc
fpr, tpr, _ = roc_curve(y_true, y_pred_proba)
roc_auc = auc(fpr, tpr)
```

### 回归问题指标

1. **均方误差 (MSE)**
```python
from sklearn.metrics import mean_squared_error
mse = mean_squared_error(y_true, y_pred)
```

2. **平均绝对误差 (MAE)**
```python
from sklearn.metrics import mean_absolute_error
mae = mean_absolute_error(y_true, y_pred)
```

3. **R方分数**
```python
from sklearn.metrics import r2_score
r2 = r2_score(y_true, y_pred)
```

## 过拟合与欠拟合

### 识别方法

1. **学习曲线**
```python
from sklearn.model_selection import learning_curve

train_sizes, train_scores, val_scores = learning_curve(
    model, X, y, cv=5, n_jobs=-1, 
    train_sizes=np.linspace(0.1, 1.0, 10))
```

2. **验证曲线**
```python
from sklearn.model_selection import validation_curve

param_range = np.logspace(-6, -1, 5)
train_scores, val_scores = validation_curve(
    model, X, y, param_name="param", param_range=param_range,
    cv=5, scoring="accuracy", n_jobs=-1)
```

### 解决方法

1. **过拟合解决方案**
   - 增加训练数据
   - 减少模型复杂度
   - 使用正则化
   - 使用集成方法
   - 早停法

2. **欠拟合解决方案**
   - 增加模型复杂度
   - 减少正则化
   - 添加新特征
   - 增加训练时间

## 模型选择

### 网格搜索
```python
from sklearn.model_selection import GridSearchCV

param_grid = {
    'C': [0.1, 1, 10],
    'kernel': ['rbf', 'linear']
}
grid_search = GridSearchCV(model, param_grid, cv=5)
grid_search.fit(X_train, y_train)
```

### 随机搜索
```python
from sklearn.model_selection import RandomizedSearchCV

param_distributions = {
    'C': scipy.stats.expon(scale=100),
    'kernel': ['rbf', 'linear']
}
random_search = RandomizedSearchCV(
    model, param_distributions, n_iter=100, cv=5)
random_search.fit(X_train, y_train)
```

## 最佳实践

1. **数据集划分**
   - 确保训练集和测试集分布一致
   - 使用分层抽样保持类别比例
   - 保持测试集完全独立

2. **交叉验证**
   - 使用K折交叉验证评估模型稳定性
   - 对于小数据集，考虑使用留一法
   - 分类问题使用分层K折交叉验证

3. **评估指标选择**
   - 根据问题特点选择合适的指标
   - 考虑业务需求和成本
   - 使用多个互补的指标

4. **模型调优**
   - 从简单模型开始
   - 使用网格搜索或随机搜索调参
   - 注意过拟合风险

5. **结果报告**
   - 报告完整的评估指标
   - 包含置信区间
   - 可视化结果 
# 模型优化

模型优化是提升机器学习模型性能的关键步骤。本文介绍主要的模型优化方法和技巧。

## 超参数调优

### 网格搜索 (Grid Search)

系统地搜索预定义的参数空间。

```python
from sklearn.model_selection import GridSearchCV
from sklearn.svm import SVC

# 定义参数网格
param_grid = {
    'C': [0.1, 1, 10],
    'kernel': ['rbf', 'linear'],
    'gamma': ['scale', 'auto', 0.1, 1],
}

# 创建网格搜索对象
grid_search = GridSearchCV(
    SVC(),
    param_grid,
    cv=5,
    scoring='accuracy',
    n_jobs=-1
)

# 执行搜索
grid_search.fit(X_train, y_train)

# 获取最佳参数
print("Best parameters:", grid_search.best_params_)
print("Best score:", grid_search.best_score_)
```

### 随机搜索 (Random Search)

从参数分布中随机采样。

```python
from sklearn.model_selection import RandomizedSearchCV
from scipy.stats import uniform, randint

# 定义参数分布
param_distributions = {
    'C': uniform(0.1, 10),
    'kernel': ['rbf', 'linear'],
    'gamma': uniform(0.1, 1)
}

# 创建随机搜索对象
random_search = RandomizedSearchCV(
    SVC(),
    param_distributions,
    n_iter=100,
    cv=5,
    scoring='accuracy',
    n_jobs=-1
)

# 执行搜索
random_search.fit(X_train, y_train)
```

### 贝叶斯优化

使用概率模型指导搜索。

```python
from skopt import BayesSearchCV

# 定义搜索空间
search_spaces = {
    'C': (1e-6, 1e+6, 'log-uniform'),
    'gamma': (1e-6, 1e+1, 'log-uniform'),
    'kernel': ['rbf', 'linear']
}

# 创建贝叶斯搜索对象
bayes_search = BayesSearchCV(
    SVC(),
    search_spaces,
    n_iter=50,
    cv=5
)

# 执行搜索
bayes_search.fit(X_train, y_train)
```

## 正则化

### L1正则化 (Lasso)

```python
from sklearn.linear_model import Lasso

# 创建带L1正则化的模型
lasso = Lasso(alpha=0.1)
lasso.fit(X_train, y_train)
```

### L2正则化 (Ridge)

```python
from sklearn.linear_model import Ridge

# 创建带L2正则化的模型
ridge = Ridge(alpha=0.1)
ridge.fit(X_train, y_train)
```

### 弹性网络 (Elastic Net)

```python
from sklearn.linear_model import ElasticNet

# 创建弹性网络模型
elastic_net = ElasticNet(alpha=0.1, l1_ratio=0.5)
elastic_net.fit(X_train, y_train)
```

### Dropout (神经网络)

```python
from tensorflow.keras.layers import Dense, Dropout
from tensorflow.keras.models import Sequential

model = Sequential([
    Dense(128, activation='relu'),
    Dropout(0.5),
    Dense(64, activation='relu'),
    Dropout(0.3),
    Dense(1, activation='sigmoid')
])
```

## 集成学习

### Bagging

```python
from sklearn.ensemble import BaggingClassifier
from sklearn.tree import DecisionTreeClassifier

# 创建Bagging模型
bagging = BaggingClassifier(
    DecisionTreeClassifier(),
    n_estimators=100,
    max_samples=0.8,
    max_features=0.8
)
bagging.fit(X_train, y_train)
```

### Boosting

1. **AdaBoost**
```python
from sklearn.ensemble import AdaBoostClassifier

adaboost = AdaBoostClassifier(
    n_estimators=100,
    learning_rate=0.1
)
adaboost.fit(X_train, y_train)
```

2. **Gradient Boosting**
```python
from sklearn.ensemble import GradientBoostingClassifier

gb = GradientBoostingClassifier(
    n_estimators=100,
    learning_rate=0.1,
    max_depth=3
)
gb.fit(X_train, y_train)
```

3. **XGBoost**
```python
import xgboost as xgb

xgb_model = xgb.XGBClassifier(
    n_estimators=100,
    learning_rate=0.1,
    max_depth=3
)
xgb_model.fit(X_train, y_train)
```

4. **LightGBM**
```python
import lightgbm as lgb

lgb_model = lgb.LGBMClassifier(
    n_estimators=100,
    learning_rate=0.1,
    max_depth=3
)
lgb_model.fit(X_train, y_train)
```

## 模型选择

### 交叉验证

```python
from sklearn.model_selection import cross_val_score

# 执行k折交叉验证
scores = cross_val_score(model, X, y, cv=5)
print("Cross-validation scores:", scores)
print("Average score:", scores.mean())
```

### 模型比较

```python
from sklearn.model_selection import cross_validate

# 定义多个模型
models = {
    'svm': SVC(),
    'rf': RandomForestClassifier(),
    'gb': GradientBoostingClassifier()
}

# 比较模型性能
results = {}
for name, model in models.items():
    cv_results = cross_validate(
        model, X, y,
        cv=5,
        scoring=['accuracy', 'precision', 'recall', 'f1']
    )
    results[name] = cv_results
```

## 优化策略

### 1. 数据预处理优化

- 特征缩放
- 处理缺失值
- 处理异常值
- 特征选择

### 2. 模型架构优化

- 调整网络层数和神经元数量
- 选择合适的激活函数
- 优化损失函数
- 调整批量大小

### 3. 训练过程优化

- 学习率调度
- 早停法
- 模型检查点
- 数据增强

### 4. 集成策略

- 模型平均
- 投票分类器
- Stacking
- Blending

## 性能优化技巧

1. **内存优化**
```python
# 减少数据类型精度
X = X.astype('float32')

# 使用稀疏矩阵
from scipy.sparse import csr_matrix
X_sparse = csr_matrix(X)
```

2. **计算优化**
```python
# 并行处理
from joblib import Parallel, delayed

def parallel_process(func, data, n_jobs=-1):
    return Parallel(n_jobs=n_jobs)(
        delayed(func)(item) for item in data
    )
```

3. **GPU加速**
```python
# 使用GPU训练（TensorFlow示例）
import tensorflow as tf
with tf.device('/GPU:0'):
    model.fit(X_train, y_train)
```

## 最佳实践

1. **系统方法**
   - 建立基准模型
   - 逐步改进
   - 记录实验结果
   - 验证改进效果

2. **避免过拟合**
   - 使用交叉验证
   - 应用正则化
   - 简化模型
   - 增加训练数据

3. **效率考虑**
   - 平衡计算资源
   - 优化训练时间
   - 控制模型大小
   - 考虑部署需求

4. **监控与维护**
   - 跟踪模型性能
   - 定期重训练
   - 处理数据漂移
   - 更新优化策略 
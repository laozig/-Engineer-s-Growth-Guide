# 特征工程

特征工程是机器学习中的关键步骤，它直接影响模型的性能。本文介绍特征工程的主要方法和最佳实践。

## 特征选择

特征选择帮助减少数据维度，去除无关特征。

### 过滤法 (Filter Methods)

基于统计指标选择特征。

1. **方差选择**
```python
from sklearn.feature_selection import VarianceThreshold

# 删除低方差特征
selector = VarianceThreshold(threshold=0.1)
X_selected = selector.fit_transform(X)
```

2. **相关性分析**
```python
import pandas as pd
import seaborn as sns

# 计算相关系数矩阵
corr_matrix = df.corr()

# 可视化相关性
sns.heatmap(corr_matrix, annot=True, cmap='coolwarm')
```

3. **互信息**
```python
from sklearn.feature_selection import mutual_info_classif

# 计算特征与目标变量的互信息
mi_scores = mutual_info_classif(X, y)
```

### 包装法 (Wrapper Methods)

使用目标算法的性能来评估特征子集。

1. **递归特征消除**
```python
from sklearn.feature_selection import RFE
from sklearn.linear_model import LogisticRegression

# 选择前10个最重要的特征
rfe = RFE(estimator=LogisticRegression(), n_features_to_select=10)
X_selected = rfe.fit_transform(X, y)
```

2. **前向选择**
```python
from sklearn.feature_selection import SequentialFeatureSelector

# 前向特征选择
sfs = SequentialFeatureSelector(
    estimator=LogisticRegression(),
    n_features_to_select=10,
    direction='forward'
)
X_selected = sfs.fit_transform(X, y)
```

### 嵌入法 (Embedded Methods)

在模型训练过程中进行特征选择。

1. **Lasso正则化**
```python
from sklearn.linear_model import Lasso

# 使用L1正则化
lasso = Lasso(alpha=0.01)
lasso.fit(X, y)
```

2. **随机森林特征重要性**
```python
from sklearn.ensemble import RandomForestClassifier

# 计算特征重要性
rf = RandomForestClassifier()
rf.fit(X, y)
importances = rf.feature_importances_
```

## 特征提取

从原始特征中创建新的特征。

### 主成分分析 (PCA)
```python
from sklearn.decomposition import PCA

# 降维到2个主成分
pca = PCA(n_components=2)
X_pca = pca.fit_transform(X)

# 查看解释方差比
print(pca.explained_variance_ratio_)
```

### t-SNE
```python
from sklearn.manifold import TSNE

# 非线性降维
tsne = TSNE(n_components=2)
X_tsne = tsne.fit_transform(X)
```

### 自编码器
```python
from tensorflow.keras.layers import Input, Dense
from tensorflow.keras.models import Model

# 构建自编码器
input_dim = X.shape[1]
encoding_dim = 32

input_layer = Input(shape=(input_dim,))
encoded = Dense(encoding_dim, activation='relu')(input_layer)
decoded = Dense(input_dim, activation='sigmoid')(encoded)

autoencoder = Model(input_layer, decoded)
autoencoder.compile(optimizer='adam', loss='mse')
```

## 特征转换

### 数值特征处理

1. **标准化 (Standardization)**
```python
from sklearn.preprocessing import StandardScaler

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
```

2. **归一化 (Normalization)**
```python
from sklearn.preprocessing import MinMaxScaler

scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)
```

3. **对数转换**
```python
import numpy as np

X_log = np.log1p(X)  # log1p处理零值
```

### 类别特征处理

1. **独热编码**
```python
from sklearn.preprocessing import OneHotEncoder

encoder = OneHotEncoder(sparse=False)
X_encoded = encoder.fit_transform(X)
```

2. **标签编码**
```python
from sklearn.preprocessing import LabelEncoder

encoder = LabelEncoder()
y_encoded = encoder.fit_transform(y)
```

3. **目标编码**
```python
# 使用目标变量的均值替换类别值
def target_encode(data, feature, target):
    means = data.groupby(feature)[target].mean()
    return data[feature].map(means)
```

### 时间特征处理
```python
def extract_time_features(df, datetime_column):
    df['hour'] = df[datetime_column].dt.hour
    df['day'] = df[datetime_column].dt.day
    df['month'] = df[datetime_column].dt.month
    df['year'] = df[datetime_column].dt.year
    df['dayofweek'] = df[datetime_column].dt.dayofweek
    return df
```

## 特征缩放

### 为什么需要缩放
- 使不同尺度的特征具有可比性
- 提高优化算法的收敛速度
- 减少数值计算的误差

### 常用缩放方法

1. **Z-score标准化**
```python
from sklearn.preprocessing import StandardScaler

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
```

2. **Min-Max缩放**
```python
from sklearn.preprocessing import MinMaxScaler

scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)
```

3. **稳健缩放**
```python
from sklearn.preprocessing import RobustScaler

scaler = RobustScaler()
X_scaled = scaler.fit_transform(X)
```

## 特征工程最佳实践

1. **数据理解**
   - 了解业务含义
   - 分析数据分布
   - 检查异常值
   - 处理缺失值

2. **特征创建**
   - 基于领域知识
   - 特征组合
   - 时间特征
   - 统计特征

3. **特征选择**
   - 去除冗余特征
   - 选择重要特征
   - 验证特征效果

4. **数据预处理**
   - 处理缺失值
   - 处理异常值
   - 特征缩放
   - 编码转换

5. **验证与测试**
   - 交叉验证
   - 特征重要性分析
   - 模型性能评估

## 注意事项

1. **数据泄露**
   - 避免使用未来信息
   - 保持训练集和测试集的独立性
   - 正确处理时间序列数据

2. **特征选择**
   - 避免过度拟合
   - 考虑特征的解释性
   - 权衡计算成本

3. **特征工程流程**
   - 建立完整的特征工程管道
   - 确保可重复性
   - 记录转换步骤

4. **维护与更新**
   - 监控特征的有效性
   - 定期更新特征
   - 记录变更历史 
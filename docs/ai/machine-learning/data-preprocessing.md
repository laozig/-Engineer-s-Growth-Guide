# 数据预处理

数据预处理是机器学习中的关键步骤，它直接影响模型的性能和效果。本文介绍数据预处理的主要方法和技术。

## 数据预处理流程

### 1. 数据清洗

#### 处理缺失值
```python
import pandas as pd
import numpy as np

# 删除缺失值
df.dropna(inplace=True)

# 填充缺失值
df.fillna(df.mean())  # 均值填充
df.fillna(df.median())  # 中位数填充
df.fillna(df.mode())  # 众数填充

# 前向/后向填充
df.fillna(method='ffill')  # 前向填充
df.fillna(method='bfill')  # 后向填充
```

#### 处理异常值
```python
# Z-score方法
def remove_outliers(df, column, threshold=3):
    z_scores = np.abs((df[column] - df[column].mean()) / df[column].std())
    return df[z_scores < threshold]

# IQR方法
def remove_outliers_iqr(df, column):
    Q1 = df[column].quantile(0.25)
    Q3 = df[column].quantile(0.75)
    IQR = Q3 - Q1
    return df[(df[column] >= Q1 - 1.5*IQR) & 
             (df[column] <= Q3 + 1.5*IQR)]
```

#### 处理重复数据
```python
# 检查重复值
duplicates = df.duplicated()

# 删除重复行
df.drop_duplicates(inplace=True)

# 基于特定列删除重复
df.drop_duplicates(subset=['column1', 'column2'], keep='first')
```

### 2. 数据转换

#### 数值型数据缩放
```python
from sklearn.preprocessing import StandardScaler, MinMaxScaler

# 标准化（Z-score标准化）
scaler = StandardScaler()
scaled_data = scaler.fit_transform(data)

# 归一化（Min-Max缩放）
min_max_scaler = MinMaxScaler()
normalized_data = min_max_scaler.fit_transform(data)
```

#### 类别型数据编码
```python
# One-Hot编码
pd.get_dummies(df['category'])

# 标签编码
from sklearn.preprocessing import LabelEncoder
le = LabelEncoder()
encoded_labels = le.fit_transform(labels)

# 序号编码
from sklearn.preprocessing import OrdinalEncoder
oe = OrdinalEncoder()
encoded_ordinal = oe.fit_transform(ordinal_data)
```

#### 时间特征处理
```python
# 提取时间特征
df['year'] = df['date'].dt.year
df['month'] = df['date'].dt.month
df['day'] = df['date'].dt.day
df['weekday'] = df['date'].dt.weekday
df['hour'] = df['date'].dt.hour

# 创建时间窗口特征
df['rolling_mean'] = df['value'].rolling(window=7).mean()
```

### 3. 特征选择

#### 过滤方法
```python
from sklearn.feature_selection import SelectKBest, f_classif

# 选择K个最佳特征
selector = SelectKBest(score_func=f_classif, k=5)
X_selected = selector.fit_transform(X, y)

# 相关性分析
correlation_matrix = df.corr()
```

#### 包装方法
```python
from sklearn.feature_selection import RFE
from sklearn.linear_model import LogisticRegression

# 递归特征消除
estimator = LogisticRegression()
selector = RFE(estimator, n_features_to_select=5)
X_selected = selector.fit_transform(X, y)
```

#### 嵌入方法
```python
from sklearn.linear_model import Lasso

# Lasso特征选择
lasso = Lasso(alpha=0.01)
lasso.fit(X, y)
selected_features = X.columns[lasso.coef_ != 0]
```

### 4. 数据采样

#### 处理类别不平衡
```python
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler

# 过采样
smote = SMOTE()
X_resampled, y_resampled = smote.fit_resample(X, y)

# 欠采样
under_sampler = RandomUnderSampler()
X_resampled, y_resampled = under_sampler.fit_resample(X, y)
```

#### 数据分割
```python
from sklearn.model_selection import train_test_split

# 训练集和测试集分割
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# K折交叉验证
from sklearn.model_selection import KFold
kf = KFold(n_splits=5, shuffle=True, random_state=42)
for train_index, test_index in kf.split(X):
    X_train, X_test = X[train_index], X[test_index]
    y_train, y_test = y[train_index], y[test_index]
```

## 最佳实践

### 1. 数据探索
- 理解数据分布
- 检查特征关系
- 识别潜在问题

### 2. 处理策略
- 根据业务场景选择
- 保持处理的一致性
- 记录处理步骤

### 3. 验证检查
- 确保数据质量
- 验证转换效果
- 评估信息损失

## 常见问题

### 1. 数据质量问题
- 缺失值处理方法选择
- 异常值界定标准
- 特征尺度不一致

### 2. 处理效率问题
- 大数据集处理速度
- 内存使用优化
- 并行处理需求

### 3. 特征处理问题
- 类别特征编码方式
- 时间特征提取
- 文本数据处理

## 工具推荐

### 1. Python库
- Pandas：数据处理
- Scikit-learn：特征工程
- Numpy：数值计算

### 2. 数据清洗工具
- OpenRefine：数据清理
- Trifacta：数据整理
- Talend：数据集成

### 3. 可视化工具
- Matplotlib：绘图库
- Seaborn：统计可视化
- Plotly：交互式可视化

## 注意事项

1. 数据泄露
   - 避免使用未来信息
   - 保持训练测试集独立
   - 注意特征创建顺序

2. 处理顺序
   - 先进行数据清洗
   - 再进行特征转换
   - 最后进行特征选择

3. 可重复性
   - 记录预处理步骤
   - 保存转换参数
   - 建立处理流水线 
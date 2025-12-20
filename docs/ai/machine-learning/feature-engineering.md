# 特征工程

特征工程是机器学习中的关键步骤，它能够显著影响模型的性能。本文将详细介绍特征工程的各个方面，包括数据预处理、特征选择、特征提取和特征转换等技术。

## 目录

1. [数据预处理](#数据预处理)
2. [特征选择](#特征选择)
3. [特征提取](#特征提取)
4. [特征转换](#特征转换)
5. [特征构造](#特征构造)
6. [最佳实践](#最佳实践)

## 数据预处理

### 处理缺失值

1. **删除策略**
```python
import pandas as pd
import numpy as np

# 删除包含缺失值的行
df_cleaned = df.dropna()

# 删除缺失值超过50%的列
df_cleaned = df.dropna(thresh=len(df)*0.5, axis=1)
```

2. **填充策略**
```python
# 使用均值填充
df['column'].fillna(df['column'].mean(), inplace=True)

# 使用中位数填充
df['column'].fillna(df['column'].median(), inplace=True)

# 使用众数填充
df['column'].fillna(df['column'].mode()[0], inplace=True)

# 前向填充
df['column'].fillna(method='ffill', inplace=True)

# 后向填充
df['column'].fillna(method='bfill', inplace=True)
```

3. **高级填充方法**
```python
from sklearn.impute import SimpleImputer, KNNImputer

# 使用SimpleImputer
imputer = SimpleImputer(strategy='mean')
X_imputed = imputer.fit_transform(X)

# 使用KNN填充
imputer = KNNImputer(n_neighbors=5)
X_imputed = imputer.fit_transform(X)
```

### 处理异常值

1. **检测异常值**
```python
# 使用IQR方法
Q1 = df['column'].quantile(0.25)
Q3 = df['column'].quantile(0.75)
IQR = Q3 - Q1
lower_bound = Q1 - 1.5 * IQR
upper_bound = Q3 + 1.5 * IQR

# 找出异常值
outliers = df[(df['column'] < lower_bound) | (df['column'] > upper_bound)]
```

2. **处理异常值**
```python
# 删除异常值
df = df[(df['column'] >= lower_bound) & (df['column'] <= upper_bound)]

# 截断异常值
df['column'] = df['column'].clip(lower_bound, upper_bound)
```

3. **使用稳健统计方法**
```python
from sklearn.preprocessing import RobustScaler

# 使用稳健缩放器
scaler = RobustScaler()
X_scaled = scaler.fit_transform(X)
```

## 特征选择

### 过滤法

1. **方差选择**
```python
from sklearn.feature_selection import VarianceThreshold

# 删除低方差特征
selector = VarianceThreshold(threshold=0.1)
X_selected = selector.fit_transform(X)
```

2. **相关性分析**
```python
# 计算相关系数矩阵
correlation = df.corr()

# 找出高相关特征
threshold = 0.8
high_corr_features = np.where(np.abs(correlation) > threshold)

# 可视化相关性矩阵
import seaborn as sns
sns.heatmap(correlation, annot=True, cmap='coolwarm')
```

3. **互信息**
```python
from sklearn.feature_selection import mutual_info_classif

# 计算特征与目标变量的互信息
mi_scores = mutual_info_classif(X, y)
mi_scores = pd.Series(mi_scores, index=X.columns)
mi_scores.sort_values(ascending=False)
```

### 包装法

1. **递归特征消除**
```python
from sklearn.feature_selection import RFE
from sklearn.linear_model import LogisticRegression

# 选择最佳的N个特征
rfe = RFE(estimator=LogisticRegression(), n_features_to_select=10)
X_selected = rfe.fit_transform(X, y)
```

2. **前向特征选择**
```python
from sklearn.feature_selection import SequentialFeatureSelector

# 前向选择
sfs = SequentialFeatureSelector(
    estimator=LogisticRegression(),
    n_features_to_select=10,
    direction='forward'
)
X_selected = sfs.fit_transform(X, y)
```

### 嵌入法

1. **Lasso特征选择**
```python
from sklearn.linear_model import Lasso

# 使用L1正则化进行特征选择
lasso = Lasso(alpha=0.01)
lasso.fit(X, y)

# 获取特征重要性
feature_importance = pd.Series(np.abs(lasso.coef_), index=X.columns)
```

2. **随机森林特征重要性**
```python
from sklearn.ensemble import RandomForestClassifier

# 使用随机森林计算特征重要性
rf = RandomForestClassifier()
rf.fit(X, y)
feature_importance = pd.Series(rf.feature_importances_, index=X.columns)
```

## 特征提取

### 主成分分析 (PCA)
```python
from sklearn.decomposition import PCA

# 降维到指定维度
pca = PCA(n_components=2)
X_pca = pca.fit_transform(X)

# 查看解释方差比
print("Explained variance ratio:", pca.explained_variance_ratio_)

# 可视化
plt.scatter(X_pca[:, 0], X_pca[:, 1], c=y)
plt.xlabel('First Principal Component')
plt.ylabel('Second Principal Component')
```

### t-SNE
```python
from sklearn.manifold import TSNE

# 非线性降维
tsne = TSNE(n_components=2, random_state=42)
X_tsne = tsne.fit_transform(X)

# 可视化
plt.scatter(X_tsne[:, 0], X_tsne[:, 1], c=y)
plt.xlabel('t-SNE 1')
plt.ylabel('t-SNE 2')
```

### UMAP
```python
import umap

# UMAP降维
reducer = umap.UMAP()
X_umap = reducer.fit_transform(X)

# 可视化
plt.scatter(X_umap[:, 0], X_umap[:, 1], c=y)
plt.xlabel('UMAP 1')
plt.ylabel('UMAP 2')
```

## 特征转换

### 数值特征处理

1. **标准化**
```python
from sklearn.preprocessing import StandardScaler

# Z-score标准化
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
```

2. **归一化**
```python
from sklearn.preprocessing import MinMaxScaler

# Min-Max归一化
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)
```

3. **幂变换**
```python
from sklearn.preprocessing import PowerTransformer

# Box-Cox或Yeo-Johnson变换
pt = PowerTransformer(method='yeo-johnson')
X_transformed = pt.fit_transform(X)
```

### 类别特征处理

1. **标签编码**
```python
from sklearn.preprocessing import LabelEncoder

# 对单个类别特征进行编码
le = LabelEncoder()
y_encoded = le.fit_transform(y)
```

2. **独热编码**
```python
from sklearn.preprocessing import OneHotEncoder

# 对类别特征进行独热编码
encoder = OneHotEncoder(sparse=False)
X_encoded = encoder.fit_transform(X)
```

3. **目标编码**
```python
# 自定义目标编码函数
def target_encode(train, test, column, target):
    # 计算每个类别的目标均值
    means = train.groupby(column)[target].mean()
    
    # 对训练集和测试集进行编码
    train_encoded = train[column].map(means)
    test_encoded = test[column].map(means)
    
    return train_encoded, test_encoded
```

## 特征构造

### 多项式特征
```python
from sklearn.preprocessing import PolynomialFeatures

# 创建多项式特征
poly = PolynomialFeatures(degree=2)
X_poly = poly.fit_transform(X)
```

### 交互特征
```python
# 创建特征交互
def create_interactions(df, features):
    for i in range(len(features)):
        for j in range(i+1, len(features)):
            name = f"{features[i]}_{features[j]}_interaction"
            df[name] = df[features[i]] * df[features[j]]
    return df
```

### 时间特征
```python
def extract_datetime_features(df, datetime_column):
    df['hour'] = df[datetime_column].dt.hour
    df['day'] = df[datetime_column].dt.day
    df['month'] = df[datetime_column].dt.month
    df['year'] = df[datetime_column].dt.year
    df['dayofweek'] = df[datetime_column].dt.dayofweek
    df['is_weekend'] = df['dayofweek'].isin([5, 6]).astype(int)
    
    return df
```

## 最佳实践

### 特征工程流水线
```python
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer

# 创建数值和类别特征的转换流水线
numeric_features = ['age', 'salary']
categorical_features = ['department', 'title']

numeric_transformer = Pipeline(steps=[
    ('imputer', SimpleImputer(strategy='median')),
    ('scaler', StandardScaler())
])

categorical_transformer = Pipeline(steps=[
    ('imputer', SimpleImputer(strategy='constant', fill_value='missing')),
    ('onehot', OneHotEncoder(drop='first'))
])

preprocessor = ColumnTransformer(
    transformers=[
        ('num', numeric_transformer, numeric_features),
        ('cat', categorical_transformer, categorical_features)
    ])

# 创建完整的流水线
pipeline = Pipeline(steps=[
    ('preprocessor', preprocessor),
    ('classifier', RandomForestClassifier())
])
```

### 特征选择流水线
```python
# 创建特征选择流水线
feature_selection = Pipeline([
    ('variance', VarianceThreshold(threshold=0.01)),
    ('mutual_info', SelectKBest(mutual_info_classif, k=10))
])

# 完整的机器学习流水线
pipeline = Pipeline([
    ('preprocessing', preprocessor),
    ('feature_selection', feature_selection),
    ('classifier', RandomForestClassifier())
])
```

### 验证与评估
```python
from sklearn.model_selection import cross_val_score

# 评估特征工程的效果
scores = cross_val_score(pipeline, X, y, cv=5)
print(f"Cross-validation scores: {scores}")
print(f"Average score: {scores.mean():.3f} (+/- {scores.std() * 2:.3f})")
```

## 注意事项

1. **数据泄露预防**
   - 在训练集上拟合转换器
   - 使用流水线封装所有转换
   - 保持测试集的独立性

2. **内存管理**
   - 及时释放不需要的数据
   - 使用适当的数据类型
   - 考虑稀疏矩阵表示

3. **计算效率**
   - 选择合适的算法
   - 使用并行处理
   - 增量学习方法

4. **可解释性**
   - 保持特征的可解释性
   - 记录转换步骤
   - 文档化特征含义 
# 支持向量机 (Support Vector Machine, SVM)

支持向量机是一种强大的监督学习算法，广泛应用于分类和回归问题。它通过寻找最优超平面来实现数据分类，具有良好的泛化能力和处理高维数据的能力。本文将详细介绍支持向量机的原理、实现方法和实际应用。

## 目录
- [基本概念](#基本概念)
- [数学原理](#数学原理)
- [核函数](#核函数)
- [Python实现](#python实现)
- [模型评估](#模型评估)
- [实际应用案例](#实际应用案例)
- [优化技巧](#优化技巧)
- [优缺点分析](#优缺点分析)

## 基本概念

支持向量机的核心思想是找到一个最优的超平面，使得不同类别的数据点被该超平面分开，且距离超平面最近的点（即支持向量）到超平面的距离尽可能大。

### 关键术语

- **超平面**：在n维空间中的n-1维子空间，用于分隔不同类别的数据点
- **支持向量**：距离超平面最近的数据点，决定了超平面的位置和方向
- **间隔**：支持向量到超平面的距离，SVM的目标是最大化这个间隔
- **软间隔**：允许部分数据点被错误分类，以提高模型的泛化能力
- **核技巧**：通过核函数将数据映射到高维空间，使线性不可分的数据变为线性可分

### SVM的类型

- **线性SVM**：使用线性核函数，适用于线性可分的数据
- **非线性SVM**：使用非线性核函数（如多项式核、RBF核），适用于线性不可分的数据
- **支持向量回归(SVR)**：SVM的回归版本，用于预测连续值

## 数学原理

### 线性可分SVM

对于线性可分的二分类问题，SVM的目标是找到一个超平面：

$$w \cdot x + b = 0$$

使得所有数据点满足：

$$y_i(w \cdot x_i + b) \geq 1, \forall i$$

其中$y_i \in \{-1, 1\}$是类别标签，$x_i$是特征向量。

最大化间隔等价于最小化$\|w\|$，因此优化问题变为：

$$\min_{w, b} \frac{1}{2}\|w\|^2$$
$$\text{s.t. } y_i(w \cdot x_i + b) \geq 1, \forall i$$

### 软间隔SVM

对于线性不完全可分的数据，引入松弛变量$\xi_i$和惩罚参数C：

$$\min_{w, b, \xi} \frac{1}{2}\|w\|^2 + C\sum_{i=1}^{n}\xi_i$$
$$\text{s.t. } y_i(w \cdot x_i + b) \geq 1 - \xi_i, \forall i$$
$$\xi_i \geq 0, \forall i$$

参数C控制了对误分类的惩罚程度：
- C较大：更强调正确分类，可能导致过拟合
- C较小：更强调最大化间隔，可能导致欠拟合

### 对偶问题

通过拉格朗日乘子法，原问题可转化为对偶问题：

$$\max_{\alpha} \sum_{i=1}^{n}\alpha_i - \frac{1}{2}\sum_{i=1}^{n}\sum_{j=1}^{n}\alpha_i\alpha_j y_i y_j x_i \cdot x_j$$
$$\text{s.t. } 0 \leq \alpha_i \leq C, \forall i \text{ 且 } \sum_{i=1}^{n}\alpha_i y_i = 0$$

其中$\alpha_i$是拉格朗日乘子，只有支持向量对应的$\alpha_i > 0$。

## 核函数

核函数使SVM能够在高维特征空间中构建超平面，而无需显式计算高维映射。

### 常用核函数

1. **线性核**：$K(x_i, x_j) = x_i \cdot x_j$
   - 适用于线性可分的数据

2. **多项式核**：$K(x_i, x_j) = (\gamma x_i \cdot x_j + r)^d$
   - 参数：多项式次数d，$\gamma$和r
   - 适用于非线性但有明确多项式关系的数据

3. **径向基函数(RBF)核/高斯核**：$K(x_i, x_j) = \exp(-\gamma \|x_i - x_j\|^2)$
   - 参数：$\gamma$控制影响半径
   - 最常用的核函数，适用于大多数非线性问题

4. **Sigmoid核**：$K(x_i, x_j) = \tanh(\gamma x_i \cdot x_j + r)$
   - 参数：$\gamma$和r
   - 源于神经网络，适用于某些特定问题

### 核函数选择

- **线性核**：数据量大、特征数多时首选
- **RBF核**：数据量适中、特征数不太多时的通用选择
- **多项式核**：特定问题，如自然语言处理中的序列数据
- **自定义核**：根据特定领域知识设计

## Python实现

### 使用scikit-learn实现SVM

#### 分类问题

```python
import numpy as np
from sklearn import svm
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn import datasets

# 加载数据
iris = datasets.load_iris()
X = iris.data[:, :2]  # 为了可视化，只使用前两个特征
y = iris.target

# 划分训练集和测试集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

# 特征缩放（SVM对特征缩放敏感）
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# 创建和训练线性SVM模型
linear_svm = svm.SVC(kernel='linear', C=1.0, random_state=42)
linear_svm.fit(X_train_scaled, y_train)

# 创建和训练RBF核SVM模型
rbf_svm = svm.SVC(kernel='rbf', gamma='scale', C=1.0, random_state=42)
rbf_svm.fit(X_train_scaled, y_train)

# 预测
y_pred_linear = linear_svm.predict(X_test_scaled)
y_pred_rbf = rbf_svm.predict(X_test_scaled)

# 评估线性SVM
print("线性SVM评估结果:")
print(f"准确率: {accuracy_score(y_test, y_pred_linear):.4f}")
print("混淆矩阵:")
print(confusion_matrix(y_test, y_pred_linear))
print("分类报告:")
print(classification_report(y_test, y_pred_linear, target_names=iris.target_names))

# 评估RBF核SVM
print("\nRBF核SVM评估结果:")
print(f"准确率: {accuracy_score(y_test, y_pred_rbf):.4f}")
print("混淆矩阵:")
print(confusion_matrix(y_test, y_pred_rbf))
print("分类报告:")
print(classification_report(y_test, y_pred_rbf, target_names=iris.target_names))
```

#### 可视化决策边界

```python
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap

def plot_decision_boundary(X, y, model, title):
    h = 0.02  # 网格步长
    x_min, x_max = X[:, 0].min() - 1, X[:, 0].max() + 1
    y_min, y_max = X[:, 1].min() - 1, X[:, 1].max() + 1
    xx, yy = np.meshgrid(np.arange(x_min, x_max, h), np.arange(y_min, y_max, h))
    
    # 预测网格点的类别
    Z = model.predict(np.c_[xx.ravel(), yy.ravel()])
    Z = Z.reshape(xx.shape)
    
    # 绘制决策边界
    plt.figure(figsize=(10, 8))
    cmap_light = ListedColormap(['#FFAAAA', '#AAFFAA', '#AAAAFF'])
    cmap_bold = ListedColormap(['#FF0000', '#00FF00', '#0000FF'])
    
    plt.contourf(xx, yy, Z, alpha=0.3, cmap=cmap_light)
    plt.scatter(X[:, 0], X[:, 1], c=y, cmap=cmap_bold, edgecolors='k', s=20)
    
    # 标记支持向量
    plt.scatter(model.support_vectors_[:, 0], model.support_vectors_[:, 1], 
                s=100, facecolors='none', edgecolors='k')
    
    plt.title(title)
    plt.xlabel('特征1')
    plt.ylabel('特征2')
    plt.tight_layout()
    plt.show()

# 可视化线性SVM和RBF核SVM的决策边界
plot_decision_boundary(X_train_scaled, y_train, linear_svm, '线性SVM决策边界')
plot_decision_boundary(X_train_scaled, y_train, rbf_svm, 'RBF核SVM决策边界')
```

#### 回归问题

```python
from sklearn.svm import SVR
from sklearn.metrics import mean_squared_error, r2_score

# 加载数据
boston = datasets.load_boston()
X = boston.data
y = boston.target

# 划分训练集和测试集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

# 特征缩放
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# 创建和训练SVR模型
svr = SVR(kernel='rbf', C=100, gamma='auto', epsilon=0.1)
svr.fit(X_train_scaled, y_train)

# 预测
y_pred = svr.predict(X_test_scaled)

# 评估模型
mse = mean_squared_error(y_test, y_pred)
r2 = r2_score(y_test, y_pred)
print(f"均方误差: {mse:.4f}")
print(f"R²分数: {r2:.4f}")
```

## 模型评估

### 评估指标

1. **分类问题**
   - 准确率、精确率、召回率、F1分数
   - 混淆矩阵
   - ROC曲线和AUC

2. **回归问题**
   - 均方误差（MSE）
   - 平均绝对误差（MAE）
   - R²分数

### 交叉验证

```python
from sklearn.model_selection import cross_val_score

# 分类问题交叉验证
svm_clf = svm.SVC(kernel='rbf', C=1.0, gamma='scale', random_state=42)
scores = cross_val_score(svm_clf, X, y, cv=5)
print(f"交叉验证分数: {scores.mean():.4f} (+/- {scores.std() * 2:.4f})")

# 回归问题交叉验证
svr = SVR(kernel='rbf', C=100, gamma='auto', epsilon=0.1)
scores = cross_val_score(svr, X, y, cv=5, scoring='neg_mean_squared_error')
print(f"交叉验证MSE: {-scores.mean():.4f} (+/- {scores.std() * 2:.4f})")
```

## 实际应用案例

### 癌症诊断

```python
import pandas as pd
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.metrics import classification_report, confusion_matrix, roc_curve, auc
import matplotlib.pyplot as plt

# 加载数据
cancer = datasets.load_breast_cancer()
X = cancer.data
y = cancer.target

# 划分训练集和测试集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

# 特征缩放
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# 超参数优化
param_grid = {
    'C': [0.1, 1, 10, 100],
    'gamma': ['scale', 'auto', 0.1, 0.01],
    'kernel': ['rbf', 'linear', 'poly']
}

grid_search = GridSearchCV(
    SVC(probability=True, random_state=42),
    param_grid,
    cv=5,
    scoring='accuracy',
    n_jobs=-1
)
grid_search.fit(X_train_scaled, y_train)

# 最优参数
print(f"最优参数: {grid_search.best_params_}")
best_model = grid_search.best_estimator_

# 预测
y_pred = best_model.predict(X_test_scaled)
y_prob = best_model.predict_proba(X_test_scaled)[:, 1]

# 评估模型
print("混淆矩阵:")
print(confusion_matrix(y_test, y_pred))
print("\n分类报告:")
print(classification_report(y_test, y_pred, target_names=['恶性', '良性']))

# 绘制ROC曲线
fpr, tpr, _ = roc_curve(y_test, y_prob)
roc_auc = auc(fpr, tpr)

plt.figure(figsize=(8, 6))
plt.plot(fpr, tpr, label=f'ROC曲线 (AUC = {roc_auc:.4f})')
plt.plot([0, 1], [0, 1], 'k--')
plt.xlabel('假阳性率')
plt.ylabel('真阳性率')
plt.title('ROC曲线')
plt.legend(loc='lower right')
plt.show()

# 特征重要性（基于线性SVM的权重）
if best_model.kernel == 'linear':
    feature_importance = pd.DataFrame({
        '特征': cancer.feature_names,
        '重要性': np.abs(best_model.coef_[0])
    })
    feature_importance = feature_importance.sort_values('重要性', ascending=False)
    
    plt.figure(figsize=(12, 8))
    plt.barh(feature_importance['特征'][:10], feature_importance['重要性'][:10])
    plt.xlabel('重要性')
    plt.ylabel('特征')
    plt.title('SVM特征重要性（基于线性核）')
    plt.tight_layout()
    plt.show()
```

## 优化技巧

### 1. 特征工程

SVM对特征的质量和数量敏感：

- **特征缩放**：必须进行特征缩放，使所有特征在相似的范围内
- **特征选择**：移除不相关特征，可以提高性能和减少计算成本
- **降维**：对于高维数据，可以使用PCA等降维技术

```python
from sklearn.decomposition import PCA
from sklearn.feature_selection import SelectKBest, f_classif

# 使用PCA降维
pca = PCA(n_components=10)
X_train_pca = pca.fit_transform(X_train_scaled)
X_test_pca = pca.transform(X_test_scaled)

# 使用特征选择
selector = SelectKBest(f_classif, k=10)
X_train_selected = selector.fit_transform(X_train_scaled, y_train)
X_test_selected = selector.transform(X_test_scaled)
```

### 2. 超参数调优

SVM的性能高度依赖于超参数的选择：

- **C**：控制误分类的惩罚程度
- **gamma**：RBF核参数，控制决策边界的平滑度
- **kernel**：核函数类型
- **degree**：多项式核的次数
- **epsilon**：SVR中允许的误差

```python
# 使用随机搜索进行超参数调优
from sklearn.model_selection import RandomizedSearchCV
from scipy.stats import reciprocal, uniform

param_distributions = {
    'C': reciprocal(0.1, 1000),
    'gamma': reciprocal(1e-4, 1e-1),
    'kernel': ['rbf', 'linear', 'poly', 'sigmoid'],
    'degree': [2, 3, 4, 5]
}

random_search = RandomizedSearchCV(
    SVC(random_state=42),
    param_distributions,
    n_iter=100,
    cv=5,
    scoring='accuracy',
    n_jobs=-1,
    random_state=42
)
random_search.fit(X_train_scaled, y_train)

print(f"最优参数: {random_search.best_params_}")
```

### 3. 处理大规模数据

标准SVM在大规模数据集上计算成本高，可以考虑：

- **线性SVM**：对于大数据集，优先考虑线性SVM
- **SGD分类器**：使用随机梯度下降训练的线性SVM

```python
from sklearn.linear_model import SGDClassifier

# 使用SGD分类器实现线性SVM
sgd_svm = SGDClassifier(
    loss='hinge',  # hinge损失对应线性SVM
    penalty='l2',
    alpha=0.0001,
    max_iter=1000,
    tol=1e-3,
    random_state=42
)
sgd_svm.fit(X_train_scaled, y_train)
```

## 优缺点分析

### 优点

1. **高效处理高维数据**：SVM在特征数量大于样本数量时仍然有效
2. **内存效率**：只使用支持向量进行预测，节省内存
3. **多种核函数**：通过不同核函数适应各种数据分布
4. **理论基础扎实**：有完善的统计学习理论支持
5. **泛化能力强**：最大化间隔原则有助于提高泛化能力
6. **避免局部最小值**：凸优化问题保证全局最优解

### 缺点

1. **计算复杂度高**：训练时间随样本数量增加而显著增加，不适合大规模数据
2. **超参数敏感**：性能高度依赖于超参数选择
3. **特征缩放依赖**：必须进行特征缩放才能获得好的结果
4. **解释性差**：难以直观理解模型的决策过程
5. **不直接提供概率输出**：需要额外计算才能获得概率估计

## 应用场景

SVM适用于各种场景，包括：

1. **文本分类**：如垃圾邮件检测、情感分析
2. **图像识别**：人脸识别、手写字符识别
3. **生物信息学**：蛋白质分类、基因表达分析
4. **医学诊断**：疾病分类、癌症检测
5. **金融分析**：信用评分、股票预测

## 参考资料

1. Vapnik, V. (1995). The Nature of Statistical Learning Theory. Springer.
2. scikit-learn官方文档
3. 《统计学习方法》- 李航
4. 《Pattern Recognition and Machine Learning》- Christopher Bishop 
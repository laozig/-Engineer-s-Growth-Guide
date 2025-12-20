# K-means聚类 (K-means Clustering)

K-means聚类是一种常用的无监督学习算法，用于将数据集划分为K个不同的簇（cluster）。本文将详细介绍K-means聚类的原理、实现方法和实际应用。

## 目录
- [基本概念](#基本概念)
- [算法原理](#算法原理)
- [Python实现](#python实现)
- [评估聚类效果](#评估聚类效果)
- [实际应用案例](#实际应用案例)
- [优化技巧](#优化技巧)
- [优缺点分析](#优缺点分析)

## 基本概念

K-means聚类是一种基于距离的聚类算法，其目标是将n个数据点划分为k个簇，使得每个数据点属于离它最近的簇中心（质心）。

### 聚类分析

聚类分析是无监督学习的一种，旨在将数据点分组，使得同一组内的数据点彼此相似，而不同组之间的数据点相异。主要的聚类方法包括：

- **基于距离的聚类**：如K-means、K-medoids
- **基于密度的聚类**：如DBSCAN、OPTICS
- **基于层次的聚类**：如凝聚层次聚类、分裂层次聚类
- **基于分布的聚类**：如高斯混合模型

### K-means的基本思想

K-means算法的核心思想是：
1. 选择K个初始质心（通常随机选择）
2. 将每个数据点分配到最近的质心，形成K个簇
3. 重新计算每个簇的质心（取簇内所有点的均值）
4. 重复步骤2和3，直到质心不再显著变化或达到最大迭代次数

## 算法原理

### 数学表达

给定数据集 $X = \{x_1, x_2, ..., x_n\}$，K-means算法的目标是找到K个簇 $C = \{C_1, C_2, ..., C_K\}$，使得以下目标函数（簇内平方和，WCSS）最小化：

$$J = \sum_{k=1}^{K} \sum_{x \in C_k} \|x - \mu_k\|^2$$

其中：
- $\mu_k$ 是簇 $C_k$ 的质心（均值向量）
- $\|x - \mu_k\|$ 是数据点 $x$ 到质心 $\mu_k$ 的欧氏距离

### 算法步骤

1. **初始化**：随机选择K个数据点作为初始质心 $\mu_1, \mu_2, ..., \mu_K$
2. **分配**：将每个数据点分配到最近的质心所代表的簇
   $$C_k = \{x : \|x - \mu_k\|^2 \leq \|x - \mu_j\|^2 \; \forall j, 1 \leq j \leq K\}$$
3. **更新**：重新计算每个簇的质心
   $$\mu_k = \frac{1}{|C_k|} \sum_{x \in C_k} x$$
4. **收敛**：重复步骤2和3，直到质心不再显著变化或达到最大迭代次数

### 初始化方法

1. **随机选择**：从数据集中随机选择K个点作为初始质心
2. **K-means++**：一种改进的初始化方法，步骤如下：
   - 随机选择一个数据点作为第一个质心
   - 对于每个后续质心，选择与现有质心距离最远的点（基于概率）
   - 这种方法通常能得到更好的聚类结果

## Python实现

### 使用scikit-learn实现K-means

```python
import numpy as np
import matplotlib.pyplot as plt
from sklearn.cluster import KMeans
from sklearn.datasets import make_blobs

# 生成模拟数据
X, y_true = make_blobs(n_samples=300, centers=4, cluster_std=0.60, random_state=0)

# 创建并训练K-means模型
kmeans = KMeans(n_clusters=4, init='k-means++', max_iter=300, n_init=10, random_state=0)
y_kmeans = kmeans.fit_predict(X)

# 获取质心和标签
centers = kmeans.cluster_centers_
labels = kmeans.labels_

# 可视化聚类结果
plt.figure(figsize=(10, 8))
plt.scatter(X[:, 0], X[:, 1], c=y_kmeans, s=50, cmap='viridis')
plt.scatter(centers[:, 0], centers[:, 1], c='red', s=200, alpha=0.75, marker='X')
plt.title('K-means聚类结果')
plt.xlabel('特征1')
plt.ylabel('特征2')
plt.show()

# 打印模型信息
print(f"聚类中心: \n{centers}")
print(f"每个簇的样本数: {np.bincount(labels)}")
print(f"惯性（簇内平方和）: {kmeans.inertia_:.2f}")
```

### 从零实现K-means

```python
def kmeans_from_scratch(X, k, max_iters=100, tol=1e-4):
    """
    从零实现K-means聚类算法
    
    参数:
    X: 形状为(n_samples, n_features)的数据集
    k: 簇的数量
    max_iters: 最大迭代次数
    tol: 收敛容差
    
    返回:
    centers: 最终的聚类中心
    labels: 每个样本的簇标签
    """
    # 随机选择k个样本作为初始质心
    n_samples, n_features = X.shape
    idx = np.random.choice(n_samples, k, replace=False)
    centers = X[idx, :]
    
    for i in range(max_iters):
        # 分配样本到最近的质心
        distances = np.zeros((n_samples, k))
        for j in range(k):
            distances[:, j] = np.sum((X - centers[j])**2, axis=1)
        labels = np.argmin(distances, axis=1)
        
        # 保存旧质心用于检查收敛
        old_centers = centers.copy()
        
        # 更新质心
        for j in range(k):
            if np.sum(labels == j) > 0:  # 确保簇非空
                centers[j] = np.mean(X[labels == j], axis=0)
        
        # 检查收敛
        if np.sum((centers - old_centers)**2) < tol:
            break
    
    return centers, labels

# 使用自定义K-means函数
centers_custom, labels_custom = kmeans_from_scratch(X, k=4)

# 可视化结果
plt.figure(figsize=(10, 8))
plt.scatter(X[:, 0], X[:, 1], c=labels_custom, s=50, cmap='viridis')
plt.scatter(centers_custom[:, 0], centers_custom[:, 1], c='red', s=200, alpha=0.75, marker='X')
plt.title('自定义K-means聚类结果')
plt.xlabel('特征1')
plt.ylabel('特征2')
plt.show()
```

### 确定最佳K值：肘部法则

```python
# 使用肘部法则确定最佳K值
wcss = []  # 簇内平方和
for i in range(1, 11):
    kmeans = KMeans(n_clusters=i, init='k-means++', max_iter=300, n_init=10, random_state=0)
    kmeans.fit(X)
    wcss.append(kmeans.inertia_)

# 绘制肘部图
plt.figure(figsize=(10, 6))
plt.plot(range(1, 11), wcss, marker='o', linestyle='-')
plt.title('肘部法则')
plt.xlabel('簇的数量')
plt.ylabel('WCSS（簇内平方和）')
plt.grid(True)
plt.show()
```

## 评估聚类效果

### 内部评估指标

1. **簇内平方和（WCSS/惯性）**：
   ```python
   wcss = kmeans.inertia_
   ```

2. **轮廓系数（Silhouette Coefficient）**：
   ```python
   from sklearn.metrics import silhouette_score
   silhouette_avg = silhouette_score(X, labels)
   print(f"轮廓系数: {silhouette_avg:.3f}")
   ```

3. **Calinski-Harabasz指数**：
   ```python
   from sklearn.metrics import calinski_harabasz_score
   ch_score = calinski_harabasz_score(X, labels)
   print(f"Calinski-Harabasz指数: {ch_score:.3f}")
   ```

4. **Davies-Bouldin指数**：
   ```python
   from sklearn.metrics import davies_bouldin_score
   db_score = davies_bouldin_score(X, labels)
   print(f"Davies-Bouldin指数: {db_score:.3f}")  # 越小越好
   ```

### 外部评估指标（当有真实标签时）

1. **调整兰德指数（Adjusted Rand Index）**：
   ```python
   from sklearn.metrics import adjusted_rand_score
   ari = adjusted_rand_score(y_true, labels)
   print(f"调整兰德指数: {ari:.3f}")
   ```

2. **归一化互信息（Normalized Mutual Information）**：
   ```python
   from sklearn.metrics import normalized_mutual_info_score
   nmi = normalized_mutual_info_score(y_true, labels)
   print(f"归一化互信息: {nmi:.3f}")
   ```

### 可视化聚类结果

1. **轮廓图**：
   ```python
   from sklearn.metrics import silhouette_samples
   import matplotlib.cm as cm
   
   # 计算每个样本的轮廓系数
   silhouette_vals = silhouette_samples(X, labels)
   
   # 绘制轮廓图
   plt.figure(figsize=(12, 8))
   y_ticks = []
   y_lower, y_upper = 0, 0
   
   for i in range(k):
       cluster_silhouette_vals = silhouette_vals[labels == i]
       cluster_silhouette_vals.sort()
       y_upper += len(cluster_silhouette_vals)
       color = cm.nipy_spectral(float(i) / k)
       plt.barh(range(y_lower, y_upper), cluster_silhouette_vals, height=1.0, 
               edgecolor='none', color=color)
       y_ticks.append((y_lower + y_upper) / 2)
       y_lower += len(cluster_silhouette_vals)
   
   silhouette_avg = np.mean(silhouette_vals)
   plt.axvline(x=silhouette_avg, color="red", linestyle="--")
   plt.yticks(y_ticks, range(k))
   plt.title('轮廓图')
   plt.xlabel('轮廓系数')
   plt.ylabel('簇标签')
   plt.show()
   ```

## 实际应用案例

### 客户分群

```python
import pandas as pd
import numpy as np
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
import matplotlib.pyplot as plt
import seaborn as sns

# 加载客户数据
# 假设数据包含RFM特征：Recency（最近一次购买时间）、Frequency（购买频率）、Monetary（消费金额）
data = pd.read_csv('customer_data.csv')

# 选择用于聚类的特征
features = ['Recency', 'Frequency', 'Monetary']
X = data[features].values

# 数据标准化
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# 使用肘部法则确定最佳K值
wcss = []
for i in range(1, 11):
    kmeans = KMeans(n_clusters=i, init='k-means++', max_iter=300, n_init=10, random_state=42)
    kmeans.fit(X_scaled)
    wcss.append(kmeans.inertia_)

# 绘制肘部图
plt.figure(figsize=(10, 6))
plt.plot(range(1, 11), wcss, marker='o', linestyle='-')
plt.title('肘部法则')
plt.xlabel('簇的数量')
plt.ylabel('WCSS')
plt.grid(True)
plt.show()

# 假设我们选择K=4
kmeans = KMeans(n_clusters=4, init='k-means++', max_iter=300, n_init=10, random_state=42)
clusters = kmeans.fit_predict(X_scaled)

# 将聚类结果添加到原始数据
data['Cluster'] = clusters

# 分析每个簇的特征
cluster_summary = data.groupby('Cluster')[features].mean()
print("各簇的平均特征值:")
print(cluster_summary)

# 可视化聚类结果
plt.figure(figsize=(15, 5))

# RFM三维散点图
ax1 = plt.subplot(131, projection='3d')
scatter = ax1.scatter(X_scaled[:, 0], X_scaled[:, 1], X_scaled[:, 2], c=clusters, cmap='viridis')
ax1.set_title('客户分群 - 3D视图')
ax1.set_xlabel('Recency (标准化)')
ax1.set_ylabel('Frequency (标准化)')
ax1.set_zlabel('Monetary (标准化)')
plt.colorbar(scatter)

# 特征均值雷达图
ax2 = plt.subplot(132, polar=True)
categories = features
N = len(categories)
angles = [n / float(N) * 2 * np.pi for n in range(N)]
angles += angles[:1]  # 闭合雷达图

for i in range(4):
    values = cluster_summary.iloc[i].values.tolist()
    values += values[:1]  # 闭合雷达图
    ax2.plot(angles, values, linewidth=2, linestyle='solid', label=f'簇 {i}')
    ax2.fill(angles, values, alpha=0.1)

ax2.set_xticks(angles[:-1])
ax2.set_xticklabels(categories)
ax2.set_title('各簇特征均值')
ax2.legend(loc='upper right')

# 箱线图比较
ax3 = plt.subplot(133)
sns.boxplot(x='Cluster', y='Monetary', data=data)
ax3.set_title('各簇消费金额分布')

plt.tight_layout()
plt.show()

# 客户分群解释
cluster_names = {
    0: '高价值客户',  # 高频率、高金额、低近期性
    1: '潜力客户',    # 中频率、中金额、中近期性
    2: '休眠客户',    # 低频率、低金额、高近期性
    3: '新客户'       # 低频率、低金额、低近期性
}

# 添加分群名称
data['Cluster_Name'] = data['Cluster'].map(cluster_names)

# 查看各分群的客户数量
print("\n各分群的客户数量:")
print(data['Cluster_Name'].value_counts())

# 为每个分群制定营销策略
marketing_strategies = {
    '高价值客户': '提供VIP服务，交叉销售高端产品',
    '潜力客户': '提供个性化推荐，增加购买频率',
    '休眠客户': '发送重新激活邮件，提供特别优惠',
    '新客户': '欢迎计划，介绍核心产品'
}

for name, strategy in marketing_strategies.items():
    print(f"{name}: {strategy}")
```

## 优化技巧

### 1. 初始化方法

```python
# 使用K-means++初始化（默认）
kmeans = KMeans(n_clusters=k, init='k-means++')

# 使用随机初始化
kmeans = KMeans(n_clusters=k, init='random')

# 使用自定义初始点
initial_centers = np.array([[0, 0], [1, 1], [2, 2]])
kmeans = KMeans(n_clusters=3, init=initial_centers, n_init=1)
```

### 2. 处理大规模数据

```python
# 使用Mini-Batch K-means
from sklearn.cluster import MiniBatchKMeans

mbk = MiniBatchKMeans(n_clusters=k, batch_size=100, max_iter=100)
mbk.fit(X)
```

### 3. 特征工程

```python
# 特征缩放
from sklearn.preprocessing import StandardScaler, MinMaxScaler

# 标准化（均值为0，方差为1）
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# 归一化（缩放到[0,1]区间）
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)

# 降维
from sklearn.decomposition import PCA

pca = PCA(n_components=2)
X_reduced = pca.fit_transform(X_scaled)
```

### 4. 处理异常值

```python
# 使用DBSCAN检测并移除异常值
from sklearn.cluster import DBSCAN

# 使用DBSCAN识别异常值
dbscan = DBSCAN(eps=0.5, min_samples=5)
outlier_labels = dbscan.fit_predict(X_scaled)

# 过滤掉异常值（标签为-1）
X_filtered = X_scaled[outlier_labels != -1]

# 在过滤后的数据上应用K-means
kmeans = KMeans(n_clusters=k)
kmeans.fit(X_filtered)
```

## 优缺点分析

### 优点

1. **简单易实现**：算法思想简单，易于理解和实现
2. **计算效率高**：时间复杂度为O(n*k*d*i)，其中n为样本数，k为簇数，d为特征数，i为迭代次数
3. **可扩展性好**：适用于大型数据集，有Mini-Batch版本进一步提高效率
4. **收敛性好**：理论上保证会收敛到局部最优解

### 缺点

1. **需要预先指定K值**：聚类数量K需要事先确定，不易选择最佳值
2. **对初始质心敏感**：不同的初始质心可能导致不同的聚类结果
3. **对异常值敏感**：异常值会显著影响质心位置和聚类结果
4. **只能发现球形簇**：基于欧氏距离的K-means只能发现形状相近的球形簇
5. **结果不确定性**：多次运行可能得到不同结果

## 应用场景

K-means聚类广泛应用于各种场景，包括：

1. **客户分群**：根据购买行为将客户划分为不同群体
2. **图像分割**：将图像像素分为不同区域
3. **文档聚类**：将相似主题的文档归为一组
4. **异常检测**：识别与主要簇距离较远的点作为异常
5. **数据压缩**：用质心代表一组相似的数据点

## 参考资料

1. MacQueen, J. (1967). Some methods for classification and analysis of multivariate observations.
2. Arthur, D., & Vassilvitskii, S. (2007). k-means++: The advantages of careful seeding.
3. scikit-learn官方文档: https://scikit-learn.org/stable/modules/clustering.html
4. 《机器学习实战》- Peter Harrington 
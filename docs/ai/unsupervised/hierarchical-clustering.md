# 层次聚类 (Hierarchical Clustering)

层次聚类是一种无监督学习算法，它通过创建数据点的层次结构来进行聚类，无需预先指定簇的数量。本文将详细介绍层次聚类的原理、实现方法和实际应用。

## 目录
- [基本概念](#基本概念)
- [算法原理](#算法原理)
- [Python实现](#python实现)
- [评估聚类效果](#评估聚类效果)
- [实际应用案例](#实际应用案例)
- [优化技巧](#优化技巧)
- [优缺点分析](#优缺点分析)

## 基本概念

层次聚类通过构建聚类的层次结构来组织数据，可以自顶向下（分裂）或自底向上（凝聚）进行。

### 层次聚类的类型

1. **凝聚层次聚类（Agglomerative Hierarchical Clustering）**
   - 自底向上的方法
   - 初始时每个数据点作为一个独立的簇
   - 迭代合并最相似的两个簇，直到所有点合并为一个簇

2. **分裂层次聚类（Divisive Hierarchical Clustering）**
   - 自顶向下的方法
   - 初始时所有数据点在一个簇中
   - 迭代分裂最不相似的簇，直到每个数据点成为独立的簇

### 层次聚类的优势

- 不需要预先指定簇的数量
- 可以产生聚类的层次结构（树状图/树形图）
- 适用于任何形状的簇
- 结果确定性，多次运行得到相同结果

## 算法原理

### 凝聚层次聚类算法步骤

1. **初始化**：将每个数据点视为一个独立的簇
2. **计算距离**：计算所有簇对之间的距离
3. **合并**：合并距离最小的两个簇
4. **更新距离**：更新新簇与其他簇之间的距离
5. **重复**：重复步骤3和4，直到只剩一个簇或达到预定的簇数量

### 距离度量

簇间距离（或相似度）的计算方法有多种：

1. **单链接（Single Linkage）**：两个簇中最近的两个点之间的距离
   $$d(C_i, C_j) = \min_{x \in C_i, y \in C_j} d(x, y)$$

2. **全链接（Complete Linkage）**：两个簇中最远的两个点之间的距离
   $$d(C_i, C_j) = \max_{x \in C_i, y \in C_j} d(x, y)$$

3. **平均链接（Average Linkage）**：两个簇中所有点对之间距离的平均值
   $$d(C_i, C_j) = \frac{1}{|C_i||C_j|} \sum_{x \in C_i} \sum_{y \in C_j} d(x, y)$$

4. **Ward方法**：合并后簇内方差增加最小的两个簇
   $$d(C_i, C_j) = \sqrt{\frac{|C_i||C_j|}{|C_i|+|C_j|}} \|m_i - m_j\|$$
   其中$m_i$和$m_j$是簇$C_i$和$C_j$的质心

### 树形图（Dendrogram）

树形图是层次聚类结果的可视化表示：
- 纵轴表示簇之间的距离或相似度
- 横轴表示数据点或簇
- 连接线表示合并操作
- 通过在特定高度"切割"树形图可以得到不同数量的簇

## Python实现

### 使用scikit-learn实现层次聚类

```python
import numpy as np
import matplotlib.pyplot as plt
from sklearn.cluster import AgglomerativeClustering
from sklearn.datasets import make_blobs
from scipy.cluster.hierarchy import dendrogram, linkage
from scipy.spatial.distance import pdist

# 生成模拟数据
X, y_true = make_blobs(n_samples=300, centers=4, cluster_std=0.60, random_state=0)

# 创建并训练层次聚类模型
# 使用Ward方法，指定簇的数量为4
model = AgglomerativeClustering(n_clusters=4, linkage='ward')
y_hc = model.fit_predict(X)

# 可视化聚类结果
plt.figure(figsize=(10, 8))
plt.scatter(X[:, 0], X[:, 1], c=y_hc, s=50, cmap='viridis')
plt.title('层次聚类结果')
plt.xlabel('特征1')
plt.ylabel('特征2')
plt.show()

# 生成树形图数据
# 注意：scikit-learn的AgglomerativeClustering不直接提供树形图数据
# 使用SciPy的linkage函数
Z = linkage(X, method='ward')

# 绘制树形图
plt.figure(figsize=(12, 8))
dendrogram(Z)
plt.title('层次聚类树形图')
plt.xlabel('数据点')
plt.ylabel('距离')
plt.axhline(y=1.5, color='r', linestyle='--')  # 在特定高度切割树形图
plt.show()

# 使用不同的链接方法
linkage_methods = ['single', 'complete', 'average', 'ward']
plt.figure(figsize=(15, 10))

for i, method in enumerate(linkage_methods):
    plt.subplot(2, 2, i+1)
    Z = linkage(X, method=method)
    dendrogram(Z)
    plt.title(f'{method.capitalize()} 链接方法')
    plt.xlabel('数据点')
    plt.ylabel('距离')

plt.tight_layout()
plt.show()
```

### 从零实现层次聚类

```python
def hierarchical_clustering_from_scratch(X, n_clusters=None, linkage='single'):
    """
    从零实现凝聚层次聚类
    
    参数:
    X: 形状为(n_samples, n_features)的数据集
    n_clusters: 簇的数量，如果为None，则返回完整的合并历史
    linkage: 链接方法，'single', 'complete', 或 'average'
    
    返回:
    labels: 每个样本的簇标签
    merge_history: 合并历史，每行表示一次合并操作
    """
    n_samples = X.shape[0]
    
    # 初始化：每个点是一个簇
    clusters = [[i] for i in range(n_samples)]
    labels = np.arange(n_samples)
    
    # 计算所有点对之间的距离
    distances = np.zeros((n_samples, n_samples))
    for i in range(n_samples):
        for j in range(i+1, n_samples):
            distances[i, j] = np.sqrt(np.sum((X[i] - X[j])**2))
            distances[j, i] = distances[i, j]
    
    # 记录合并历史
    merge_history = []
    
    # 迭代合并簇
    current_n_clusters = n_samples
    while current_n_clusters > 1:
        # 找到距离最小的两个簇
        min_dist = np.inf
        merge_i, merge_j = -1, -1
        
        for i in range(len(clusters)):
            for j in range(i+1, len(clusters)):
                # 根据链接方法计算簇间距离
                if linkage == 'single':
                    # 单链接：最小距离
                    cluster_dist = np.min([distances[a, b] for a in clusters[i] for b in clusters[j]])
                elif linkage == 'complete':
                    # 全链接：最大距离
                    cluster_dist = np.max([distances[a, b] for a in clusters[i] for b in clusters[j]])
                elif linkage == 'average':
                    # 平均链接：平均距离
                    cluster_dist = np.mean([distances[a, b] for a in clusters[i] for b in clusters[j]])
                
                if cluster_dist < min_dist:
                    min_dist = cluster_dist
                    merge_i, merge_j = i, j
        
        # 记录合并操作
        merge_history.append([clusters[merge_i][0], clusters[merge_j][0], min_dist, len(clusters[merge_i]) + len(clusters[merge_j])])
        
        # 合并簇
        clusters[merge_i].extend(clusters[merge_j])
        clusters.pop(merge_j)
        
        # 更新标签
        for idx in clusters[merge_i]:
            labels[idx] = merge_i
        
        current_n_clusters -= 1
        
        # 如果达到指定的簇数量，则停止
        if n_clusters is not None and current_n_clusters == n_clusters:
            break
    
    return labels, np.array(merge_history)

# 使用自定义层次聚类函数
labels_custom, merge_history = hierarchical_clustering_from_scratch(X, n_clusters=4, linkage='single')

# 可视化结果
plt.figure(figsize=(10, 8))
plt.scatter(X[:, 0], X[:, 1], c=labels_custom, s=50, cmap='viridis')
plt.title('自定义层次聚类结果')
plt.xlabel('特征1')
plt.ylabel('特征2')
plt.show()
```

### 确定最佳簇数量

```python
# 使用树形图确定最佳簇数量
plt.figure(figsize=(12, 8))
Z = linkage(X, method='ward')
dendrogram(Z)
plt.title('层次聚类树形图')
plt.xlabel('数据点')
plt.ylabel('距离')
plt.grid(True)
plt.show()

# 通过观察树形图中的"跳跃"来确定最佳簇数量
last_merge_distances = Z[:, 2]
plt.figure(figsize=(10, 6))
plt.plot(range(len(last_merge_distances)), last_merge_distances[::-1], marker='o')
plt.title('合并距离图')
plt.xlabel('合并步骤')
plt.ylabel('距离')
plt.grid(True)
plt.show()
```

## 评估聚类效果

### 内部评估指标

1. **轮廓系数（Silhouette Coefficient）**：
   ```python
   from sklearn.metrics import silhouette_score
   silhouette_avg = silhouette_score(X, y_hc)
   print(f"轮廓系数: {silhouette_avg:.3f}")
   ```

2. **Calinski-Harabasz指数**：
   ```python
   from sklearn.metrics import calinski_harabasz_score
   ch_score = calinski_harabasz_score(X, y_hc)
   print(f"Calinski-Harabasz指数: {ch_score:.3f}")
   ```

3. **Davies-Bouldin指数**：
   ```python
   from sklearn.metrics import davies_bouldin_score
   db_score = davies_bouldin_score(X, y_hc)
   print(f"Davies-Bouldin指数: {db_score:.3f}")  # 越小越好
   ```

### 外部评估指标（当有真实标签时）

1. **调整兰德指数（Adjusted Rand Index）**：
   ```python
   from sklearn.metrics import adjusted_rand_score
   ari = adjusted_rand_score(y_true, y_hc)
   print(f"调整兰德指数: {ari:.3f}")
   ```

2. **归一化互信息（Normalized Mutual Information）**：
   ```python
   from sklearn.metrics import normalized_mutual_info_score
   nmi = normalized_mutual_info_score(y_true, y_hc)
   print(f"归一化互信息: {nmi:.3f}")
   ```

### 可视化评估

1. **轮廓图**：
   ```python
   from sklearn.metrics import silhouette_samples
   import matplotlib.cm as cm
   
   # 计算每个样本的轮廓系数
   silhouette_vals = silhouette_samples(X, y_hc)
   
   # 绘制轮廓图
   plt.figure(figsize=(12, 8))
   y_ticks = []
   y_lower, y_upper = 0, 0
   
   for i in range(4):  # 假设有4个簇
       cluster_silhouette_vals = silhouette_vals[y_hc == i]
       cluster_silhouette_vals.sort()
       y_upper += len(cluster_silhouette_vals)
       color = cm.nipy_spectral(float(i) / 4)
       plt.barh(range(y_lower, y_upper), cluster_silhouette_vals, height=1.0, 
               edgecolor='none', color=color)
       y_ticks.append((y_lower + y_upper) / 2)
       y_lower += len(cluster_silhouette_vals)
   
   silhouette_avg = np.mean(silhouette_vals)
   plt.axvline(x=silhouette_avg, color="red", linestyle="--")
   plt.yticks(y_ticks, range(4))
   plt.title('轮廓图')
   plt.xlabel('轮廓系数')
   plt.ylabel('簇标签')
   plt.show()
   ```

2. **共现矩阵**：
   ```python
   from sklearn.metrics import confusion_matrix
   import seaborn as sns
   
   # 计算共现矩阵（如果有真实标签）
   cm = confusion_matrix(y_true, y_hc)
   
   # 绘制热力图
   plt.figure(figsize=(8, 6))
   sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
   plt.title('共现矩阵')
   plt.xlabel('预测标签')
   plt.ylabel('真实标签')
   plt.show()
   ```

## 实际应用案例

### 客户分群

```python
import pandas as pd
import numpy as np
from sklearn.cluster import AgglomerativeClustering
from sklearn.preprocessing import StandardScaler
import matplotlib.pyplot as plt
import seaborn as sns
from scipy.cluster.hierarchy import dendrogram, linkage

# 加载客户数据
# 假设数据包含RFM特征：Recency（最近一次购买时间）、Frequency（购买频率）、Monetary（消费金额）
data = pd.read_csv('customer_data.csv')

# 选择用于聚类的特征
features = ['Recency', 'Frequency', 'Monetary']
X = data[features].values

# 数据标准化
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# 使用树形图确定最佳簇数量
plt.figure(figsize=(12, 8))
Z = linkage(X_scaled, method='ward')
dendrogram(Z)
plt.title('客户层次聚类树形图')
plt.xlabel('客户')
plt.ylabel('距离')
plt.axhline(y=5, color='r', linestyle='--')  # 在特定高度切割树形图
plt.show()

# 假设我们选择K=4
hc = AgglomerativeClustering(n_clusters=4, linkage='ward')
clusters = hc.fit_predict(X_scaled)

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
```

### 基因表达数据聚类

```python
# 假设我们有基因表达数据
import pandas as pd
import numpy as np
from sklearn.cluster import AgglomerativeClustering
import matplotlib.pyplot as plt
import seaborn as sns
from scipy.cluster.hierarchy import dendrogram, linkage

# 加载基因表达数据
# 行是基因，列是样本
gene_data = pd.read_csv('gene_expression.csv', index_col=0)

# 数据标准化
gene_data_scaled = (gene_data - gene_data.mean()) / gene_data.std()

# 计算基因之间的相关性
gene_correlation = gene_data_scaled.T.corr()

# 将相关性转换为距离（1 - 相关性）
gene_distance = 1 - gene_correlation

# 执行层次聚类
Z = linkage(gene_distance, method='average')

# 绘制树形图
plt.figure(figsize=(15, 10))
dendrogram(Z, labels=gene_data.index, leaf_rotation=90, leaf_font_size=8)
plt.title('基因表达层次聚类')
plt.xlabel('基因')
plt.ylabel('距离')
plt.tight_layout()
plt.show()

# 根据树形图选择簇的数量（假设为5）
n_clusters = 5
hc = AgglomerativeClustering(n_clusters=n_clusters, linkage='average', affinity='precomputed')
gene_clusters = hc.fit_predict(gene_distance)

# 将聚类结果添加到原始数据
gene_data['Cluster'] = gene_clusters

# 绘制热图
plt.figure(figsize=(15, 10))
# 按簇排序基因
sorted_idx = np.argsort(gene_clusters)
sns.heatmap(gene_data_scaled.iloc[sorted_idx], cmap='viridis', 
            xticklabels=gene_data.columns, yticklabels=False)
plt.title('基因表达热图（按簇排序）')
plt.xlabel('样本')
plt.ylabel('基因')
plt.show()

# 分析每个簇的特征
for i in range(n_clusters):
    cluster_genes = gene_data.index[gene_clusters == i]
    print(f"簇 {i} 包含 {len(cluster_genes)} 个基因")
    print(f"代表性基因: {', '.join(cluster_genes[:5])}")
    print()
```

## 优化技巧

### 1. 链接方法选择

不同的链接方法适用于不同形状的簇：

```python
# 比较不同链接方法
linkage_methods = ['single', 'complete', 'average', 'ward']
plt.figure(figsize=(15, 10))

for i, method in enumerate(linkage_methods):
    plt.subplot(2, 2, i+1)
    model = AgglomerativeClustering(n_clusters=4, linkage=method)
    y_pred = model.fit_predict(X)
    plt.scatter(X[:, 0], X[:, 1], c=y_pred, s=50, cmap='viridis')
    plt.title(f'{method.capitalize()} 链接方法')
    plt.xlabel('特征1')
    plt.ylabel('特征2')

plt.tight_layout()
plt.show()
```

- **单链接**：适合发现非椭圆形簇，但容易受噪声影响（链式效应）
- **全链接**：对噪声较为鲁棒，但偏向发现紧凑的球形簇
- **平均链接**：介于单链接和全链接之间，较为平衡
- **Ward方法**：倾向于产生大小相等的簇，通常效果较好

### 2. 距离度量选择

```python
from scipy.spatial.distance import pdist, squareform

# 欧氏距离
euclidean_dist = squareform(pdist(X, metric='euclidean'))

# 曼哈顿距离
manhattan_dist = squareform(pdist(X, metric='cityblock'))

# 余弦距离
cosine_dist = squareform(pdist(X, metric='cosine'))

# 相关性距离
correlation_dist = squareform(pdist(X, metric='correlation'))
```

### 3. 处理大规模数据

对于大型数据集，可以考虑：

```python
# 1. 使用抽样
from sklearn.utils import resample
X_sampled = resample(X, n_samples=1000, random_state=42)

# 2. 先使用K-means进行预聚类，然后对质心进行层次聚类
from sklearn.cluster import KMeans
kmeans = KMeans(n_clusters=50, random_state=42)
kmeans_labels = kmeans.fit_predict(X)
centers = kmeans.cluster_centers_

# 对质心进行层次聚类
hc = AgglomerativeClustering(n_clusters=4, linkage='ward')
center_labels = hc.fit_predict(centers)

# 将质心的标签映射回原始数据点
final_labels = center_labels[kmeans_labels]
```

### 4. 特征工程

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

## 优缺点分析

### 优点

1. **不需要预先指定簇的数量**：可以通过树形图选择合适的簇数
2. **层次结构**：提供数据的层次表示，便于理解数据结构
3. **适应任意形状的簇**：通过选择不同的链接方法，可以发现不同形状的簇
4. **确定性**：结果不依赖于初始条件，多次运行得到相同结果
5. **可解释性强**：树形图直观展示了聚类过程

### 缺点

1. **计算复杂度高**：时间复杂度为O(n²log(n))，空间复杂度为O(n²)，不适合大规模数据
2. **不可逆性**：一旦合并或分裂操作完成，就不能撤销
3. **对噪声和异常值敏感**：特别是使用单链接方法时
4. **难以处理高维数据**：随着维度增加，距离度量的区分能力下降

## 应用场景

层次聚类广泛应用于各种场景，包括：

1. **生物信息学**：基因表达数据分析、蛋白质序列分类
2. **文档聚类**：构建文档的层次分类
3. **社交网络分析**：识别社区结构
4. **图像分割**：层次化图像分割
5. **市场细分**：客户分群和市场细分
6. **系统发育树构建**：生物物种分类

## 参考资料

1. Murtagh, F., & Contreras, P. (2012). Algorithms for hierarchical clustering: an overview.
2. scikit-learn官方文档: https://scikit-learn.org/stable/modules/clustering.html#hierarchical-clustering
3. 《机器学习实战》- Peter Harrington
4. 《Pattern Recognition and Machine Learning》- Christopher Bishop 
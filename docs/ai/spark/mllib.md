# Spark MLlib

本文档详细介绍Spark MLlib的核心功能、算法和使用方法，帮助开发者构建分布式机器学习应用。

## 概述

Spark MLlib是Apache Spark的机器学习库，提供常用机器学习算法的分布式实现。

### 主要特性

1. **算法支持**
   - 分类与回归
   - 聚类
   - 降维
   - 特征工程
   - 推荐系统

2. **工具集成**
   - Pipeline API
   - 模型评估
   - 模型持久化
   - 超参数调优

3. **分布式计算**
   - 数据并行处理
   - 模型并行训练
   - 内存计算优化

## 数据准备

### 加载数据

```python
# 从CSV加载
df = spark.read.csv("data.csv", header=True, inferSchema=True)

# 从LibSVM格式加载
from pyspark.ml.feature import LibSVMFileLoader
data = LibSVMFileLoader().load("data.libsvm")
```

### 特征工程

```python
from pyspark.ml.feature import (
    StringIndexer, OneHotEncoder, VectorAssembler,
    StandardScaler, MinMaxScaler
)

# 字符串索引化
indexer = StringIndexer(
    inputCol="category", 
    outputCol="categoryIndex"
)

# One-Hot编码
encoder = OneHotEncoder(
    inputCol="categoryIndex", 
    outputCol="categoryVec"
)

# 特征向量组装
assembler = VectorAssembler(
    inputCols=["feature1", "feature2", "categoryVec"],
    outputCol="features"
)

# 标准化
scaler = StandardScaler(
    inputCol="features", 
    outputCol="scaledFeatures"
)
```

## 分类算法

### 逻辑回归

```python
from pyspark.ml.classification import LogisticRegression

# 创建模型
lr = LogisticRegression(
    maxIter=10,
    regParam=0.3,
    elasticNetParam=0.8
)

# 训练模型
model = lr.fit(training)

# 预测
predictions = model.transform(test)
```

### 决策树

```python
from pyspark.ml.classification import DecisionTreeClassifier

# 创建模型
dt = DecisionTreeClassifier(
    labelCol="label",
    featuresCol="features",
    maxDepth=5
)

# 训练模型
model = dt.fit(training)
```

### 随机森林

```python
from pyspark.ml.classification import RandomForestClassifier

# 创建模型
rf = RandomForestClassifier(
    labelCol="label",
    featuresCol="features",
    numTrees=10
)

# 训练模型
model = rf.fit(training)
```

## 回归算法

### 线性回归

```python
from pyspark.ml.regression import LinearRegression

# 创建模型
lr = LinearRegression(
    maxIter=10,
    regParam=0.3,
    elasticNetParam=0.8
)

# 训练模型
model = lr.fit(training)
```

### 决策树回归

```python
from pyspark.ml.regression import DecisionTreeRegressor

# 创建模型
dt = DecisionTreeRegressor(
    featuresCol="features",
    labelCol="label"
)

# 训练模型
model = dt.fit(training)
```

## 聚类算法

### K-Means

```python
from pyspark.ml.clustering import KMeans

# 创建模型
kmeans = KMeans(
    k=3,
    seed=1,
    maxIter=20
)

# 训练模型
model = kmeans.fit(data)

# 预测
predictions = model.transform(data)
```

### 高斯混合模型

```python
from pyspark.ml.clustering import GaussianMixture

# 创建模型
gmm = GaussianMixture(
    k=3,
    maxIter=100
)

# 训练模型
model = gmm.fit(data)
```

## 推荐系统

### 协同过滤

```python
from pyspark.ml.recommendation import ALS

# 创建模型
als = ALS(
    maxIter=5,
    regParam=0.01,
    userCol="userId",
    itemCol="movieId",
    ratingCol="rating"
)

# 训练模型
model = als.fit(ratings)

# 推荐
userRecs = model.recommendForAllUsers(10)
movieRecs = model.recommendForAllItems(10)
```

## Pipeline API

### 构建Pipeline

```python
from pyspark.ml import Pipeline

# 定义Pipeline
pipeline = Pipeline(stages=[
    indexer,
    encoder,
    assembler,
    scaler,
    classifier
])

# 训练Pipeline
model = pipeline.fit(training)

# 保存Pipeline
model.save("path/to/pipeline")
```

### 模型评估

```python
from pyspark.ml.evaluation import (
    BinaryClassificationEvaluator,
    MulticlassClassificationEvaluator,
    RegressionEvaluator
)

# 二分类评估
evaluator = BinaryClassificationEvaluator(
    labelCol="label",
    rawPredictionCol="prediction",
    metricName="areaUnderROC"
)

# 多分类评估
evaluator = MulticlassClassificationEvaluator(
    labelCol="label",
    predictionCol="prediction",
    metricName="accuracy"
)

# 回归评估
evaluator = RegressionEvaluator(
    labelCol="label",
    predictionCol="prediction",
    metricName="rmse"
)
```

## 超参数调优

### 网格搜索

```python
from pyspark.ml.tuning import ParamGridBuilder, CrossValidator

# 构建参数网格
paramGrid = ParamGridBuilder() \
    .addGrid(lr.regParam, [0.1, 0.01]) \
    .addGrid(lr.fitIntercept, [False, True]) \
    .addGrid(lr.elasticNetParam, [0.0, 0.5, 1.0]) \
    .build()

# 交叉验证
crossval = CrossValidator(
    estimator=pipeline,
    estimatorParamMaps=paramGrid,
    evaluator=evaluator,
    numFolds=3
)

# 训练模型
cvModel = crossval.fit(training)
```

## 模型部署

### 模型保存与加载

```python
# 保存模型
model.save("path/to/model")

# 加载模型
from pyspark.ml.classification import LogisticRegressionModel
loadedModel = LogisticRegressionModel.load("path/to/model")
```

### 模型服务

```python
# 导出为PMML
from pyspark.ml.export import PMMLBuilder
pmmlBuilder = PMMLBuilder(sc, df, model)
pmmlBuilder.buildFile("model.pmml")

# 批量预测
predictions = model.transform(newData)
```

## 性能优化

### 数据优化

1. **数据预处理**
   - 特征标准化
   - 缺失值处理
   - 异常值检测

2. **特征选择**
   - 相关性分析
   - 主成分分析
   - L1正则化

### 计算优化

1. **并行度调优**
   - 分区优化
   - 资源配置
   - 缓存策略

2. **内存管理**
   - 数据持久化
   - GC调优
   - 内存分配

## 最佳实践

1. **数据处理**
   - 合理的数据清洗
   - 有效的特征工程
   - 适当的数据分割

2. **模型训练**
   - 交叉验证
   - 超参数调优
   - 模型集成

3. **部署运维**
   - 模型版本管理
   - 性能监控
   - 定期评估

## 参考资源

- [MLlib指南](https://spark.apache.org/docs/latest/ml-guide.html)
- [MLlib API文档](https://spark.apache.org/docs/latest/api/python/reference/pyspark.ml.html)
- [ML Pipeline指南](https://spark.apache.org/docs/latest/ml-pipeline.html) 
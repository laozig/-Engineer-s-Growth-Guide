# Spark SQL

本文档详细介绍Spark SQL的核心概念、功能特性和使用方法，帮助开发者高效处理结构化数据。

## 概述

Spark SQL是Apache Spark中用于处理结构化数据的模块，它提供了DataFrame API和SQL查询功能。

### 主要特性

1. **标准SQL支持**
   - 兼容ANSI SQL
   - 支持复杂查询
   - 内置函数库

2. **统一数据访问**
   - 多种数据源支持
   - 统一查询接口
   - 优化的存储格式

3. **优化器**
   - Catalyst优化器
   - 自动代码生成
   - 基于成本的优化

## DataFrame API

### 创建DataFrame

```python
# 从CSV文件创建
df = spark.read.csv("data.csv", header=True)

# 从JSON文件创建
df = spark.read.json("data.json")

# 从Parquet文件创建
df = spark.read.parquet("data.parquet")

# 从MySQL数据库创建
df = spark.read \
    .format("jdbc") \
    .option("url", "jdbc:mysql://localhost:3306/db") \
    .option("dbtable", "users") \
    .option("user", "username") \
    .option("password", "password") \
    .load()
```

### 基本操作

```python
# 选择列
df.select("name", "age")

# 过滤数据
df.filter(df.age > 25)

# 分组聚合
df.groupBy("department").agg({"salary": "avg"})

# 排序
df.orderBy(df.age.desc())

# 连接
df1.join(df2, df1.id == df2.id)
```

### 自定义函数

```python
# 注册UDF
from pyspark.sql.functions import udf
from pyspark.sql.types import StringType

def upper_case(s):
    return s.upper()

upper_udf = udf(upper_case, StringType())
df.withColumn("upper_name", upper_udf(df.name))
```

## SQL查询

### 创建临时视图

```python
# 注册临时视图
df.createOrReplaceTempView("users")

# 注册全局临时视图
df.createOrReplaceGlobalTempView("global_users")
```

### 执行SQL查询

```python
# 简单查询
result = spark.sql("""
    SELECT name, age 
    FROM users 
    WHERE age > 25
""")

# 复杂查询
result = spark.sql("""
    SELECT 
        department,
        AVG(salary) as avg_salary,
        COUNT(*) as emp_count
    FROM users
    GROUP BY department
    HAVING avg_salary > 50000
    ORDER BY avg_salary DESC
""")
```

## 数据源

### 内置数据源

1. **Parquet**
```python
# 读取
df = spark.read.parquet("data.parquet")

# 写入
df.write.parquet("output.parquet")
```

2. **ORC**
```python
# 读取
df = spark.read.orc("data.orc")

# 写入
df.write.orc("output.orc")
```

3. **JSON**
```python
# 读取
df = spark.read.json("data.json")

# 写入
df.write.json("output.json")
```

### 外部数据源

1. **JDBC**
```python
# 配置选项
options = {
    "url": "jdbc:postgresql://localhost:5432/db",
    "dbtable": "users",
    "user": "username",
    "password": "password"
}

# 读取
df = spark.read.format("jdbc").options(**options).load()

# 写入
df.write.format("jdbc").options(**options).mode("append").save()
```

2. **Hive**
```python
# 启用Hive支持
spark = SparkSession.builder \
    .enableHiveSupport() \
    .getOrCreate()

# 查询Hive表
df = spark.sql("SELECT * FROM hive_db.table")
```

## 性能优化

### Catalyst优化器

Catalyst优化器的工作流程：

```mermaid
graph TD
    A[SQL/DataFrame] --> B[未解析的逻辑计划]
    B --> C[解析的逻辑计划]
    C --> D[优化的逻辑计划]
    D --> E[物理计划]
    E --> F[代码生成]
```

### 缓存策略

```python
# 缓存DataFrame
df.cache()

# 设置存储级别
from pyspark.storagelevel import StorageLevel
df.persist(StorageLevel.MEMORY_AND_DISK)
```

### 分区优化

```python
# 设置分区数
df.repartition(10)

# 按列分区
df.repartition("date")

# 合并小分区
df.coalesce(5)
```

## Schema管理

### 定义Schema

```python
from pyspark.sql.types import *

schema = StructType([
    StructField("name", StringType(), True),
    StructField("age", IntegerType(), True),
    StructField("salary", DoubleType(), True)
])

df = spark.read.schema(schema).csv("data.csv")
```

### Schema演化

```python
# 添加列
df = df.withColumn("new_col", lit(None))

# 删除列
df = df.drop("old_col")

# 重命名列
df = df.withColumnRenamed("old_name", "new_name")
```

## 最佳实践

1. **查询优化**
   - 合理使用缓存
   - 避免数据倾斜
   - 使用适当的分区

2. **数据源选择**
   - 优先使用列式存储
   - 合理设置压缩格式
   - 考虑数据本地性

3. **资源配置**
   - 调整执行器内存
   - 优化shuffle设置
   - 合理设置并行度

## 调试与监控

### 执行计划

```python
# 显示逻辑计划
df.explain()

# 显示物理计划
df.explain(True)
```

### 性能指标

- 任务执行时间
- 数据扫描量
- Shuffle数据量
- 内存使用情况

## 参考资源

- [Spark SQL指南](https://spark.apache.org/docs/latest/sql-programming-guide.html)
- [DataFrame API文档](https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.DataFrame.html)
- [SQL参考](https://spark.apache.org/docs/latest/sql-ref.html) 
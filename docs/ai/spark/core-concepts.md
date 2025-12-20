# Spark核心概念

本文档详细介绍Apache Spark的核心概念、RDD编程模型以及基础组件的工作原理。

## RDD (弹性分布式数据集)

### 什么是RDD

RDD (Resilient Distributed Dataset) 是Spark的核心抽象，它是一个不可变、可分区、可并行计算的分布式数据集。

### RDD特性

1. **分区 (Partitioned)**
   - 数据分布在集群的不同节点
   - 支持自定义分区策略
   - 影响并行度和数据本地性

2. **不可变 (Immutable)**
   - 创建后不能修改
   - 保证数据一致性
   - 支持容错和重计算

3. **弹性 (Resilient)**
   - 自动处理节点故障
   - 支持数据重计算
   - 血统关系追踪

4. **类型化 (Typed)**
   - 支持强类型操作
   - 编译时类型检查
   - 类型安全的转换

### RDD操作类型

#### 转换操作 (Transformations)

```scala
// 示例：转换操作
val lines = sc.textFile("data.txt")           // 创建RDD
val words = lines.flatMap(_.split(" "))       // flatMap转换
val pairs = words.map(word => (word, 1))      // map转换
val wordCounts = pairs.reduceByKey(_ + _)     // reduce转换
```

常见转换操作：
- `map(func)`
- `flatMap(func)`
- `filter(func)`
- `distinct()`
- `union(otherRDD)`
- `intersection(otherRDD)`
- `reduceByKey(func)`
- `groupByKey()`
- `sortByKey()`

#### 动作操作 (Actions)

```scala
// 示例：动作操作
wordCounts.count()                            // 计数
wordCounts.collect()                          // 收集结果
wordCounts.saveAsTextFile("output")           // 保存结果
```

常见动作操作：
- `reduce(func)`
- `collect()`
- `count()`
- `first()`
- `take(n)`
- `saveAsTextFile(path)`
- `foreach(func)`

### 持久化 (Persistence)

RDD支持多种存储级别的持久化：

```scala
// 存储级别示例
rdd.persist(StorageLevel.MEMORY_ONLY)         // 仅内存
rdd.persist(StorageLevel.MEMORY_AND_DISK)     // 内存和磁盘
rdd.persist(StorageLevel.DISK_ONLY)           // 仅磁盘
rdd.cache()                                   // 等同于MEMORY_ONLY
```

存储级别选择建议：
1. 优先使用`MEMORY_ONLY`
2. 内存不足时使用`MEMORY_AND_DISK`
3. 需要序列化时使用`MEMORY_ONLY_SER`
4. 重计算代价高时考虑持久化

## 共享变量

### 广播变量 (Broadcast Variables)

用于高效分发大型只读数据：

```scala
// 广播变量示例
val broadcastVar = sc.broadcast(Array(1, 2, 3))
val results = data.map(x => compute(x, broadcastVar.value))
```

使用场景：
- 查找表
- 机器学习模型
- 配置信息

### 累加器 (Accumulators)

用于聚合来自执行器的信息：

```scala
// 累加器示例
val accum = sc.longAccumulator("My Accumulator")
data.foreach(x => accum.add(x))
println(accum.value)
```

应用场景：
- 计数器
- 求和器
- 调试信息收集

## 任务调度

### DAG (有向无环图)

Spark使用DAG进行任务调度：

```mermaid
graph LR
    A[输入] --> B[map]
    B --> C[filter]
    C --> D[groupBy]
    D --> E[reduce]
    E --> F[输出]
```

### Stage划分

- **ShuffleMapStage**: 产生shuffle数据的阶段
- **ResultStage**: 产生结果的阶段

### 任务类型

1. **ShuffleMapTask**
   - 在ShuffleMapStage中执行
   - 生成shuffle中间数据

2. **ResultTask**
   - 在ResultStage中执行
   - 生成最终结果

## 内存管理

### 内存区域

1. **执行内存**
   - 用于shuffle、join、sort等计算
   - 动态占用和释放

2. **存储内存**
   - 用于缓存RDD、广播变量
   - 可配置大小

3. **用户内存**
   - 用户代码使用的内存
   - 需要合理估算

### 内存配置

关键配置参数：
```properties
spark.memory.fraction=0.6
spark.memory.storageFraction=0.5
spark.shuffle.memoryFraction=0.2
```

## 性能优化

### 并行度调优

```scala
// 设置并行度
sc.parallelize(data, numPartitions)
rdd.repartition(numPartitions)
rdd.coalesce(numPartitions)
```

### 数据本地性

数据本地性级别：
1. PROCESS_LOCAL
2. NODE_LOCAL
3. RACK_LOCAL
4. ANY

### Shuffle优化

- 减少shuffle数据量
- 使用合适的聚合方式
- 调整shuffle并行度

## 最佳实践

1. **RDD设计**
   - 合理的分区数
   - 避免数据倾斜
   - 重用中间结果

2. **资源配置**
   - 合理分配内存
   - 调整执行器数量
   - 优化并行度

3. **开发建议**
   - 使用高级API
   - 及时释放资源
   - 正确处理异常

## 调试与监控

### Web UI

默认端口：4040
- 作业进度
- 存储使用
- 执行计划
- 环境信息

### 日志配置

```properties
log4j.rootCategory=INFO, console
log4j.appender.console=org.apache.log4j.ConsoleAppender
log4j.appender.console.layout=org.apache.log4j.PatternLayout
```

## 参考资源

- [Spark官方文档](https://spark.apache.org/docs/latest/)
- [RDD编程指南](https://spark.apache.org/docs/latest/rdd-programming-guide.html)
- [性能调优指南](https://spark.apache.org/docs/latest/tuning.html) 
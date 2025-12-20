# Spark GraphX

本文档详细介绍Spark GraphX的核心概念、功能特性和使用方法，帮助开发者进行分布式图计算。

## 概述

GraphX是Apache Spark的图计算引擎，提供了图的并行计算能力和图算法库。

### 主要特性

1. **统一数据模型**
   - 图和表的统一视图
   - 灵活的数据转换
   - 高效的图操作

2. **算法支持**
   - 图分析算法
   - 图挖掘算法
   - 迭代计算

3. **性能优化**
   - 顶点切分
   - 边缘存储优化
   - 计算优化

## 基本概念

### 属性图

```scala
// 创建顶点
val users: RDD[(VertexId, (String, String))] = 
  sc.parallelize(Array(
    (3L, ("rxin", "student")),
    (7L, ("jgonzal", "postdoc")),
    (5L, ("franklin", "prof")),
    (2L, ("istoica", "prof"))
  ))

// 创建边
val relationships: RDD[Edge[String]] = 
  sc.parallelize(Array(
    Edge(3L, 7L, "collab"),
    Edge(5L, 3L, "advisor"),
    Edge(2L, 5L, "colleague"),
    Edge(5L, 7L, "pi")
  ))

// 构建图
val graph = Graph(users, relationships)
```

### 图视图

1. **顶点视图**
```scala
graph.vertices.collect.foreach(println)
```

2. **边视图**
```scala
graph.edges.collect.foreach(println)
```

3. **三元组视图**
```scala
graph.triplets.collect.foreach(println)
```

## 图操作

### 基本操作

```scala
// 获取顶点数量
graph.numVertices

// 获取边数量
graph.numEdges

// 获取入度
graph.inDegrees

// 获取出度
graph.outDegrees
```

### 图转换

```scala
// 映射顶点
val newGraph = graph.mapVertices((id, attr) => attr._1)

// 映射边
val newGraph = graph.mapEdges(e => e.attr.toUpperCase)

// 反向图
val reversed = graph.reverse

// 子图
val subgraph = graph.subgraph(
  vpred = (id, attr) => attr._2 == "prof",
  epred = e => e.attr == "colleague"
)
```

## 图算法

### PageRank

```scala
// 静态PageRank
val ranks = graph.pageRank(0.0001).vertices

// 动态PageRank
val initialGraph = graph.mapVertices((id, attr) => 1.0)
val ranks = initialGraph.pregel(
  initialMsg = 0.0,
  maxIterations = 10,
  activeDirection = EdgeDirection.Out
)(
  vprog = (id, attr, msg) => 0.15 + 0.85 * msg,
  sendMsg = triplet => {
    Iterator((triplet.dstId, triplet.srcAttr / triplet.srcAttr))
  },
  mergeMsg = (a, b) => a + b
)
```

### 连通分量

```scala
// 计算连通分量
val cc = graph.connectedComponents()

// 获取结果
cc.vertices.collect.foreach(println)
```

### 最短路径

```scala
// 单源最短路径
val sourceId = 42L
val initialGraph = graph.mapVertices((id, _) =>
  if (id == sourceId) 0.0 else Double.PositiveInfinity
)

val sssp = initialGraph.pregel(Double.PositiveInfinity)(
  (id, dist, newDist) => math.min(dist, newDist),
  triplet => {
    if (triplet.srcAttr + triplet.attr < triplet.dstAttr) {
      Iterator((triplet.dstId, triplet.srcAttr + triplet.attr))
    } else {
      Iterator.empty
    }
  },
  (a, b) => math.min(a, b)
)
```

### 三角形计数

```scala
// 计算三角形数量
val triangleCount = graph.triangleCount()

// 获取结果
triangleCount.vertices.collect.foreach(println)
```

## 图分析应用

### 社交网络分析

```scala
// 计算用户影响力
def computeInfluence(g: Graph[UserData, String]): Graph[Double, String] = {
  // 结合入度、PageRank等指标
  val inDegrees = g.inDegrees
  val pageRanks = g.pageRank(0.0001).vertices
  
  g.outerJoinVertices(inDegrees) { (id, data, inDegOpt) =>
    val inDeg = inDegOpt.getOrElse(0)
    // 计算影响力分数
    data.followers * 0.3 + inDeg * 0.7
  }
}
```

### 推荐系统

```scala
// 基于图的推荐
def recommendFriends(g: Graph[UserData, String]): RDD[(VertexId, Array[VertexId])] = {
  // 找到二度连接
  val twoHops = g.aggregateMessages[Array[VertexId]](
    triplet => {
      // 发送消息给目标顶点
      triplet.sendToDst(Array(triplet.srcId))
    },
    (a, b) => a ++ b // 合并消息
  )
  
  // 过滤已有连接
  twoHops.mapValues(_.distinct)
}
```

## 性能优化

### 分区策略

```scala
// 自定义分区
val graph = Graph(
  vertices,
  edges,
  defaultVertexAttr = null,
  edgeStorageLevel = StorageLevel.MEMORY_AND_DISK,
  vertexStorageLevel = StorageLevel.MEMORY_AND_DISK
)
```

### 缓存管理

```scala
// 缓存图
graph.cache()

// 缓存顶点
graph.vertices.persist(StorageLevel.MEMORY_ONLY)

// 缓存边
graph.edges.persist(StorageLevel.MEMORY_AND_DISK)
```

### 计算优化

1. **顶点切分优化**
   - 均衡分布
   - 最小化通信
   - 本地性优化

2. **消息传递优化**
   - 批量处理
   - 消息合并
   - 方向控制

## 最佳实践

1. **数据建模**
   - 合理的图结构设计
   - 适当的属性选择
   - 有效的数据组织

2. **算法选择**
   - 问题特征分析
   - 算法复杂度评估
   - 性能需求考虑

3. **性能调优**
   - 分区策略优化
   - 内存管理
   - 计算优化

## 调试与监控

### 性能分析

```scala
// 收集统计信息
graph.vertices.count()
graph.edges.count()

// 检查分区
graph.vertices.getNumPartitions
graph.edges.getNumPartitions
```

### 可视化

```scala
// 导出图数据
def exportGraph(g: Graph[_, _], path: String): Unit = {
  g.triplets.map(t =>
    s"${t.srcId},${t.dstId},${t.attr}"
  ).saveAsTextFile(path)
}
```

## 参考资源

- [GraphX编程指南](https://spark.apache.org/docs/latest/graphx-programming-guide.html)
- [GraphX API文档](https://spark.apache.org/docs/latest/api/scala/org/apache/spark/graphx/index.html)
- [图算法库](https://spark.apache.org/docs/latest/graphx-programming-guide.html#graph-algorithms) 